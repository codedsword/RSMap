//! Core data model: targets, parameters (injection points), findings and the
//! detection report.

use rsmap_http::{Method, Request};
use serde::Serialize;
use std::fmt;

pub use rsmap_payloads::{Boundary, Dbms, Technique};

/// Where a parameter lives in the request. Mirrors sqlmap's "place" concept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Place {
    /// URL query string (`?id=1`).
    Get,
    /// Request body, `application/x-www-form-urlencoded`.
    Post,
    /// A `Cookie:` header value.
    Cookie,
    /// A custom request header value.
    Header,
    /// A JSON body field (parsing reserved for a later phase).
    Json,
    /// Inline in the URI path (`--param-del`/URI marker; reserved).
    UriInline,
}

impl Place {
    pub fn label(self) -> &'static str {
        match self {
            Place::Get => "GET",
            Place::Post => "POST",
            Place::Cookie => "Cookie",
            Place::Header => "Header",
            Place::Json => "JSON",
            Place::UriInline => "URI",
        }
    }
}

/// A candidate injection point: a named value in a known place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Parameter {
    pub place: Place,
    pub name: String,
    pub value: String,
}

/// A fully-described HTTP target plus its parsed, testable parameters.
#[derive(Debug, Clone)]
pub struct Target {
    /// Base URL without the query string.
    pub base_url: url::Url,
    pub method: Method,
    /// All testable parameters across every place.
    pub params: Vec<Parameter>,
    /// Static headers to send on every request (not tested).
    pub headers: Vec<(String, String)>,
    /// Parameters sent on every request but never tested (e.g. a `--csrf-token`
    /// field). Placed into their `place` alongside `params`.
    pub fixed: Vec<Parameter>,
}

impl Target {
    /// Tested parameters followed by fixed (never-tested) ones.
    fn all_params(&self) -> impl Iterator<Item = &Parameter> {
        self.params.iter().chain(self.fixed.iter())
    }

    /// Build a request in which `target` carries `injected_value` and every
    /// other parameter keeps its original value. All places are reassembled:
    /// GET into the query string, POST into a urlencoded body, Cookie/Header
    /// into headers.
    pub fn build_request(&self, target: &Parameter, injected_value: &str) -> Request {
        let value_for = |p: &Parameter| -> String {
            if p.place == target.place && p.name == target.name {
                injected_value.to_string()
            } else {
                p.value.clone()
            }
        };

        // Query string.
        let mut url = self.base_url.clone();
        {
            let mut qp = url.query_pairs_mut();
            qp.clear();
            for p in self.all_params().filter(|p| p.place == Place::Get) {
                qp.append_pair(&p.name, &value_for(p));
            }
        }
        if url.query() == Some("") {
            url.set_query(None);
        }

        // Body (urlencoded POST).
        let mut body: Option<String> = None;
        let post: Vec<&Parameter> = self
            .all_params()
            .filter(|p| p.place == Place::Post)
            .collect();
        if !post.is_empty() {
            let encoded: String = {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                for p in &post {
                    ser.append_pair(&p.name, &value_for(p));
                }
                ser.finish()
            };
            body = Some(encoded);
        }

        // Headers: static + cookies + custom header params.
        let mut headers = self.headers.clone();
        let cookies: Vec<String> = self
            .all_params()
            .filter(|p| p.place == Place::Cookie)
            .map(|p| format!("{}={}", p.name, encode_cookie_value(&value_for(p))))
            .collect();
        if !cookies.is_empty() {
            headers.push(("Cookie".to_string(), cookies.join("; ")));
        }
        for p in self.all_params().filter(|p| p.place == Place::Header) {
            headers.push((p.name.clone(), value_for(p)));
        }
        if body.is_some()
            && !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            headers.push((
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ));
        }

        Request {
            method: self.method,
            url: url.to_string(),
            headers,
            body,
        }
    }

    /// Build the baseline (unmodified) request.
    pub fn baseline_request(&self) -> Request {
        // Any parameter reproduces the original values; pick the first, or a
        // dummy if there are none.
        if let Some(p) = self.params.first() {
            self.build_request(p, &p.value)
        } else {
            Request::get(self.base_url.to_string())
        }
    }
}

/// Percent-encode bytes outside RFC 6265's `cookie-octet` (no `;`, `,`,
/// `"`, `\`, whitespace or control bytes) so a payload containing one of
/// them — e.g. a stacked-query sleep (`;WAITFOR DELAY...`) or any payload
/// with a space — survives as a single, intact cookie-pair instead of being
/// truncated at the first `;` by the receiving parser. Mirrors the encoding
/// GET/POST params already get via `query_pairs_mut`/`form_urlencoded`, on
/// the same assumption that the app decodes it back (as PHP, Python and
/// most frameworks do for cookies) before it reaches the SQL layer.
/// Verified live: an un-encoded MySQL stacked time-blind payload
/// (`;SELECT SLEEP(5)-- -`) sent raw in a Cookie value was truncated at the
/// `;` by a representative raw cookie parser (`testbox/app`'s `_cookie()`,
/// PHP-like), silently never reaching the database.
fn encode_cookie_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let safe = matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e);
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A confirmed injectable point.
#[derive(Debug, Clone, Serialize)]
pub struct InjectionPoint {
    pub place: Place,
    pub parameter: String,
    pub technique: Technique,
    pub dbms: Option<Dbms>,
    /// The payload (condition) that proved the injection.
    pub payload: String,
    /// Boundary that framed the payload.
    pub boundary: String,
    /// Confidence in `[0.0, 1.0]`.
    pub confidence: f64,
    /// Free-form note (e.g. observed delay, column count, error excerpt).
    pub note: String,
}

/// The full outcome of a detection run.
#[derive(Debug, Clone, Serialize)]
pub struct DetectionReport {
    pub url: String,
    pub points: Vec<InjectionPoint>,
}

impl DetectionReport {
    pub fn is_vulnerable(&self) -> bool {
        !self.points.is_empty()
    }

    /// Serialize to pretty JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}

/// A table's columns as `(name, type)` pairs.
#[derive(Debug, Clone, Serialize)]
pub struct TableColumns {
    pub db: String,
    pub table: String,
    pub columns: Vec<(String, String)>,
}

/// A dumped table: its column headers and rows (NULL rendered as `None`).
#[derive(Debug, Clone, Serialize)]
pub struct DumpTable {
    pub db: String,
    pub table: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

/// The outcome of an enumeration/extraction run (v0.2).
#[derive(Debug, Clone, Default, Serialize)]
pub struct EnumReport {
    pub url: String,
    pub dbms: Option<Dbms>,
    /// The extraction strategy that was used (e.g. "UNION query").
    pub strategy: Option<String>,
    pub banner: Option<String>,
    pub current_user: Option<String>,
    pub current_db: Option<String>,
    pub users: Option<Vec<String>>,
    pub dbs: Option<Vec<String>>,
    /// Tables enumerated per database.
    pub tables: Vec<(String, Vec<String>)>,
    /// Columns enumerated per (db, table).
    pub columns: Vec<TableColumns>,
    pub dump: Option<DumpTable>,
    /// A user `--sql-query` and its scalar result.
    pub sql_query: Option<(String, Option<String>)>,
}

impl EnumReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// True when at least one piece of data was retrieved.
    pub fn has_data(&self) -> bool {
        self.banner.is_some()
            || self.current_user.is_some()
            || self.current_db.is_some()
            || self.users.is_some()
            || self.dbs.is_some()
            || !self.tables.is_empty()
            || !self.columns.is_empty()
            || self.dump.is_some()
            || self.sql_query.is_some()
    }
}

impl fmt::Display for DetectionReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.points.is_empty() {
            return write!(f, "no injectable parameters found at {}", self.url);
        }
        writeln!(f, "target {} appears injectable:", self.url)?;
        for p in &self.points {
            writeln!(
                f,
                "  parameter '{}' ({}) — {} [{}], confidence {:.0}%{}",
                p.parameter,
                p.place.label(),
                p.technique.title(),
                p.boundary,
                p.confidence * 100.0,
                p.dbms.map(|d| format!(", DBMS: {d}")).unwrap_or_default(),
            )?;
            if !p.note.is_empty() {
                writeln!(f, "      {}", p.note)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod cookie_tests {
    use super::*;
    use rsmap_http::Method;

    fn cookie_header(value: &str) -> String {
        let target = Target {
            base_url: url::Url::parse("http://t/pref").unwrap(),
            method: Method::Get,
            params: vec![Parameter {
                place: Place::Cookie,
                name: "uid".into(),
                value: "1".into(),
            }],
            headers: Vec::new(),
            fixed: Vec::new(),
        };
        let p = &target.params[0];
        let req = target.build_request(p, value);
        req.headers
            .iter()
            .find(|(k, _)| k == "Cookie")
            .map(|(_, v)| v.clone())
            .unwrap()
    }

    #[test]
    fn plain_cookie_value_is_untouched() {
        assert_eq!(cookie_header("42"), "uid=42");
    }

    #[test]
    fn stacked_query_semicolon_is_encoded_not_truncating() {
        // A raw `;` would be read by a real Cookie parser as the start of a
        // second cookie pair, silently dropping everything after it (see
        // `encode_cookie_value`'s doc comment — verified live against
        // testbox's PHP-like parser). Encoded, the whole payload survives as
        // one cookie-pair for a server that URL-decodes cookie values.
        let header = cookie_header("1;WAITFOR DELAY '0:0:5'-- -");
        assert_eq!(header, "uid=1%3BWAITFOR%20DELAY%20'0:0:5'--%20-");
        assert!(!header.contains(';'), "no raw ';' left to split on");
    }
}
