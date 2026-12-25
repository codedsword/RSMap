//! Core data model: targets, parameters (injection points), findings and the
//! detection report.

use rsmap_http::{Method, Request};
use serde::{Deserialize, Serialize};
use std::fmt;

pub use rsmap_payloads::{Boundary, Dbms, Technique};

/// Where a parameter lives in the request. Mirrors sqlmap's "place" concept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
            .map(|p| format!("{}={}", p.name, value_for(p)))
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

/// A confirmed injectable point.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Serialize, Deserialize)]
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

    /// Parse a report back from JSON (used to resume a saved `--session`).
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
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
mod tests {
    use super::*;

    #[test]
    fn detection_report_json_round_trip() {
        let report = DetectionReport {
            url: "http://h/vuln?id=1".to_string(),
            points: vec![InjectionPoint {
                place: Place::Get,
                parameter: "id".to_string(),
                technique: Technique::BooleanBlind,
                dbms: Some(Dbms::MySql),
                payload: "1 AND 1=1".to_string(),
                boundary: "numeric".to_string(),
                confidence: 0.95,
                note: "ratio 0.8".to_string(),
            }],
        };
        let back = DetectionReport::from_json(&report.to_json()).unwrap();
        assert_eq!(back.url, report.url);
        assert_eq!(back.points.len(), 1);
        assert_eq!(back.points[0].parameter, "id");
        assert_eq!(back.points[0].technique, Technique::BooleanBlind);
        assert_eq!(back.points[0].dbms, Some(Dbms::MySql));
    }
}
