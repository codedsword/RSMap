//! Build a [`Target`] from CLI inputs or a raw HTTP request file (`-r`).

use crate::model::{Parameter, Place, Target};
use anyhow::{anyhow, Context, Result};
use rsmap_http::Method;

/// Parse a `name=value&...` string into parameters at the given place.
fn parse_pairs(s: &str, place: Place) -> Vec<Parameter> {
    url::form_urlencoded::parse(s.as_bytes())
        .map(|(k, v)| Parameter {
            place,
            name: k.into_owned(),
            value: v.into_owned(),
        })
        .collect()
}

/// Parse a `Cookie:` header value (`a=1; b=2`) into Cookie parameters.
fn parse_cookies(s: &str) -> Vec<Parameter> {
    s.split(';')
        .filter_map(|kv| {
            let kv = kv.trim();
            let (k, v) = kv.split_once('=')?;
            Some(Parameter {
                place: Place::Cookie,
                name: k.trim().to_string(),
                value: v.trim().to_string(),
            })
        })
        .collect()
}

/// Inputs gathered from the sqlmap-style CLI.
#[derive(Debug, Default, Clone)]
pub struct TargetArgs {
    pub url: Option<String>,
    pub data: Option<String>,
    pub cookie: Option<String>,
    pub method: Option<String>,
    /// Extra `Name: Value` headers.
    pub headers: Vec<String>,
}

/// Build a [`Target`] from parsed CLI arguments.
pub fn target_from_args(args: &TargetArgs) -> Result<Target> {
    let url_str = args
        .url
        .as_ref()
        .ok_or_else(|| anyhow!("a target URL (-u) is required"))?;
    let mut base_url =
        url::Url::parse(url_str).with_context(|| format!("invalid URL: {url_str}"))?;

    // Extract GET params, then strip the query from the stored base URL.
    let mut params: Vec<Parameter> = base_url
        .query_pairs()
        .map(|(k, v)| Parameter {
            place: Place::Get,
            name: k.into_owned(),
            value: v.into_owned(),
        })
        .collect();
    base_url.set_query(None);

    // POST data.
    if let Some(data) = &args.data {
        params.extend(parse_pairs(data, Place::Post));
    }

    // Cookies.
    if let Some(cookie) = &args.cookie {
        params.extend(parse_cookies(cookie));
    }

    // Custom request headers: structural ones stay static; the rest become
    // Header injection points (tested at --level 3+, see `place_in_scope`).
    let (headers, header_params) = split_headers(parse_header_list(&args.headers)?);
    params.extend(header_params);

    // Method: explicit, else POST if data present, else GET.
    let method = match args.method.as_deref().map(|m| m.to_ascii_uppercase()) {
        Some(m) if m == "POST" => Method::Post,
        Some(m) if m == "GET" => Method::Get,
        Some(other) => return Err(anyhow!("unsupported method: {other}")),
        None => {
            if args.data.is_some() {
                Method::Post
            } else {
                Method::Get
            }
        }
    };

    Ok(Target {
        base_url,
        method,
        params,
        headers,
        fixed: Vec::new(),
    })
}

/// Headers that must keep their original value on every request: injecting a
/// payload into them would break the transport or the request framing, so they
/// are never treated as injection points.
fn is_static_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-type"
            | "content-length"
            | "accept"
            | "accept-encoding"
            | "accept-language"
            | "connection"
            | "cookie"
            | "authorization"
    )
}

/// Split parsed `Name: Value` headers into (static headers to always send,
/// custom-header injection parameters). A testable header lives only as a
/// parameter: [`Target::build_request`](crate::model::Target::build_request)
/// emits `Place::Header` params itself, so keeping it in both lists would send
/// it twice.
fn split_headers(parsed: Vec<(String, String)>) -> (Vec<(String, String)>, Vec<Parameter>) {
    let mut statics = Vec::new();
    let mut params = Vec::new();
    for (name, value) in parsed {
        if is_static_header(&name) {
            statics.push((name, value));
        } else {
            params.push(Parameter {
                place: Place::Header,
                name,
                value,
            });
        }
    }
    (statics, params)
}

/// Parse `Name: Value` header strings.
fn parse_header_list(raw: &[String]) -> Result<Vec<(String, String)>> {
    raw.iter()
        .map(|h| {
            let (k, v) = h
                .split_once(':')
                .ok_or_else(|| anyhow!("header must be 'Name: Value': {h}"))?;
            Ok((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Parse a raw HTTP request file (as saved from Burp, `-r`).
///
/// Supports the request line, headers, a `Cookie` header, and an optional
/// urlencoded body. The scheme defaults to `http` unless `force_https`.
pub fn target_from_request_file(contents: &str, force_https: bool) -> Result<Target> {
    // Tolerate both CRLF and LF line endings.
    let buf: Vec<&str> = if contents.contains("\r\n") {
        contents.split("\r\n").collect()
    } else {
        contents.split('\n').collect()
    };

    let request_line = buf
        .first()
        .copied()
        .ok_or_else(|| anyhow!("empty request file"))?;
    let mut rl = request_line.split_whitespace();
    let method_s = rl
        .next()
        .ok_or_else(|| anyhow!("missing method in request line"))?;
    let path = rl
        .next()
        .ok_or_else(|| anyhow!("missing path in request line"))?;
    let method = match method_s.to_ascii_uppercase().as_str() {
        "GET" => Method::Get,
        "POST" => Method::Post,
        other => return Err(anyhow!("unsupported method in request file: {other}")),
    };

    // Headers until the first blank line.
    let mut host: Option<String> = None;
    let mut cookie_params: Vec<Parameter> = Vec::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut idx = 1;
    while idx < buf.len() {
        let line = buf[idx];
        idx += 1;
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k.to_ascii_lowercase().as_str() {
            "host" => host = Some(v.to_string()),
            "cookie" => cookie_params = parse_cookies(v),
            _ => headers.push((k.to_string(), v.to_string())),
        }
    }

    // Remaining lines form the body.
    let body: String = buf[idx..].join("\n");
    let body = body.trim_matches(['\n', '\r', '\0']).to_string();

    let host = host.ok_or_else(|| anyhow!("request file has no Host header"))?;
    let scheme = if force_https { "https" } else { "http" };
    let full = format!("{scheme}://{host}{path}");
    let mut base_url = url::Url::parse(&full).with_context(|| format!("invalid URL: {full}"))?;

    let mut params: Vec<Parameter> = base_url
        .query_pairs()
        .map(|(k, v)| Parameter {
            place: Place::Get,
            name: k.into_owned(),
            value: v.into_owned(),
        })
        .collect();
    base_url.set_query(None);

    if !body.is_empty() {
        params.extend(parse_pairs(&body, Place::Post));
    }
    params.extend(cookie_params);

    // Custom headers from the request file become Header injection points too
    // (structural headers stay static).
    let (headers, header_params) = split_headers(headers);
    params.extend(header_params);

    Ok(Target {
        base_url,
        method,
        params,
        headers,
        fixed: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_get_url() {
        let args = TargetArgs {
            url: Some("http://t/vuln?id=1&q=x".into()),
            ..Default::default()
        };
        let t = target_from_args(&args).unwrap();
        assert_eq!(t.method, Method::Get);
        assert_eq!(t.params.len(), 2);
        assert_eq!(t.base_url.as_str(), "http://t/vuln");
        assert!(t
            .params
            .iter()
            .any(|p| p.name == "id" && p.value == "1" && p.place == Place::Get));
    }

    #[test]
    fn data_implies_post() {
        let args = TargetArgs {
            url: Some("http://t/login".into()),
            data: Some("user=admin&pw=x".into()),
            ..Default::default()
        };
        let t = target_from_args(&args).unwrap();
        assert_eq!(t.method, Method::Post);
        assert!(t
            .params
            .iter()
            .any(|p| p.place == Place::Post && p.name == "user"));
    }

    #[test]
    fn parses_cookies() {
        let args = TargetArgs {
            url: Some("http://t/".into()),
            cookie: Some("sid=abc; role=1".into()),
            ..Default::default()
        };
        let t = target_from_args(&args).unwrap();
        assert_eq!(
            t.params.iter().filter(|p| p.place == Place::Cookie).count(),
            2
        );
    }

    #[test]
    fn custom_header_becomes_injection_param_but_structural_stays_static() {
        let args = TargetArgs {
            url: Some("http://t/track".into()),
            headers: vec![
                "X-User-Id: 7".into(),
                "Content-Type: application/json".into(),
            ],
            ..Default::default()
        };
        let t = target_from_args(&args).unwrap();
        // The custom header is a testable Header parameter...
        assert!(t
            .params
            .iter()
            .any(|p| p.place == Place::Header && p.name == "X-User-Id" && p.value == "7"));
        // ...and lives only in params, never duplicated into static headers.
        assert!(!t.headers.iter().any(|(k, _)| k == "X-User-Id"));
        // The structural header stays static and is not a parameter.
        assert!(t.headers.iter().any(|(k, _)| k == "Content-Type"));
        assert!(!t
            .params
            .iter()
            .any(|p| p.place == Place::Header && p.name == "Content-Type"));
    }

    #[test]
    fn request_file_custom_header_is_injectable() {
        let raw = "GET /item HTTP/1.1\r\nHost: shop.test\r\nX-Api-Key: abc\r\n\r\n";
        let t = target_from_request_file(raw, false).unwrap();
        assert!(t
            .params
            .iter()
            .any(|p| p.place == Place::Header && p.name == "X-Api-Key" && p.value == "abc"));
        // Host is never injectable and is not echoed into static headers here.
        assert!(!t
            .params
            .iter()
            .any(|p| p.place == Place::Header && p.name == "Host"));
    }

    #[test]
    fn parses_request_file() {
        let raw = "GET /item?id=5 HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=zz\r\n\r\n";
        let t = target_from_request_file(raw, false).unwrap();
        assert_eq!(t.base_url.as_str(), "http://shop.test/item");
        assert!(t
            .params
            .iter()
            .any(|p| p.name == "id" && p.place == Place::Get));
        assert!(t
            .params
            .iter()
            .any(|p| p.name == "sid" && p.place == Place::Cookie));
    }

    #[test]
    fn request_file_post_body() {
        let raw = "POST /login HTTP/1.1\nHost: a.test\nContent-Type: application/x-www-form-urlencoded\n\nu=admin&p=secret";
        let t = target_from_request_file(raw, true).unwrap();
        assert_eq!(t.method, Method::Post);
        assert_eq!(t.base_url.scheme(), "https");
        assert!(t
            .params
            .iter()
            .any(|p| p.place == Place::Post && p.name == "u"));
    }
}
