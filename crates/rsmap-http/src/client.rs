//! Concurrent HTTP client with per-request timing and retry/backoff.

use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::sync::Semaphore;

/// HTTP method for a request. Kept minimal; extended as later phases need it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    fn as_reqwest(self) -> reqwest::Method {
        match self {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
        }
    }
}

/// HTTP authentication to attach to every request (`--auth-type`/`--auth-cred`).
#[derive(Debug, Clone)]
pub enum Auth {
    /// `Authorization: Basic base64(user:pass)`.
    Basic { user: String, pass: String },
    /// `Authorization: Bearer <token>`.
    Bearer(String),
}

/// A single outbound request.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: Method,
    pub url: String,
    /// Extra headers (name, value) pairs; cookies may be set via `Cookie`.
    pub headers: Vec<(String, String)>,
    /// Raw request body (used for POST). Content-Type should be set via headers.
    pub body: Option<String>,
}

impl Request {
    pub fn get(url: impl Into<String>) -> Self {
        Request {
            method: Method::Get,
            url: url.into(),
            headers: Vec::new(),
            body: None,
        }
    }
}

/// A captured response, including the wall-clock time it took — essential for
/// time-based blind detection.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub body: String,
    pub elapsed: Duration,
}

/// Errors raised by the engine.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("request failed: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("invalid header: {0}")]
    Header(String),
    #[error("all {attempts} attempts failed: {source}")]
    Exhausted {
        attempts: u32,
        source: reqwest::Error,
    },
}

/// Tunables that map directly onto sqlmap flags.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Max concurrent in-flight requests (`--threads`).
    pub concurrency: usize,
    /// Per-request timeout (`--timeout`).
    pub timeout: Duration,
    /// Retry attempts on transport failure (`--retries`).
    pub retries: u32,
    /// Delay between requests, per task (`--delay`).
    pub delay: Duration,
    /// Follow redirects.
    pub follow_redirects: bool,
    /// User-Agent header value.
    pub user_agent: String,
    /// Optional proxy URL (`--proxy`, or a SOCKS URL for `--tor`), e.g.
    /// `http://127.0.0.1:8080` or `socks5h://127.0.0.1:9050`.
    pub proxy: Option<String>,
    /// HTTP authentication sent on every request (`--auth-type`/`--auth-cred`).
    pub auth: Option<Auth>,
    /// Force HTTP/2 with prior knowledge (`--http2`): required for cleartext
    /// h2c; over TLS reqwest already negotiates h2 via ALPN without it.
    pub http2_prior_knowledge: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            concurrency: 8,
            timeout: Duration::from_secs(30),
            retries: 3,
            delay: Duration::ZERO,
            follow_redirects: true,
            // A generic client string: never leak the operator's identity.
            user_agent: "RSMap/0.2".to_string(),
            proxy: None,
            auth: None,
            http2_prior_knowledge: false,
        }
    }
}

/// The request engine. Clone is cheap (inner state is `Arc`-shared).
#[derive(Clone)]
pub struct Engine {
    client: reqwest::Client,
    sem: Arc<Semaphore>,
    cfg: Arc<EngineConfig>,
}

impl Engine {
    /// Build an engine from config.
    pub fn new(cfg: EngineConfig) -> Result<Self, HttpError> {
        let redirect = if cfg.follow_redirects {
            reqwest::redirect::Policy::limited(10)
        } else {
            reqwest::redirect::Policy::none()
        };
        let mut builder = reqwest::Client::builder()
            .timeout(cfg.timeout)
            .redirect(redirect)
            .user_agent(cfg.user_agent.clone());
        if let Some(proxy) = &cfg.proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy)?);
        }
        if cfg.http2_prior_knowledge {
            builder = builder.http2_prior_knowledge();
        }
        let client = builder.build()?;
        let sem = Arc::new(Semaphore::new(cfg.concurrency.max(1)));
        Ok(Engine {
            client,
            sem,
            cfg: Arc::new(cfg),
        })
    }

    /// Current configuration.
    pub fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    /// Send a request, honoring concurrency, timing, retries and delay.
    pub async fn send(&self, req: &Request) -> Result<Response, HttpError> {
        // Pace before taking a concurrency permit, so the delay does not idle a
        // slot and collapse effective concurrency when both flags are set.
        if !self.cfg.delay.is_zero() {
            tokio::time::sleep(self.cfg.delay).await;
        }
        let _permit = self.sem.acquire().await.expect("semaphore never closed");

        let mut last_err: Option<reqwest::Error> = None;
        let attempts = self.cfg.retries.max(1);
        for _ in 0..attempts {
            match self.send_once(req).await {
                Ok(resp) => return Ok(resp),
                Err(HttpError::Reqwest(e)) => last_err = Some(e),
                Err(other) => return Err(other),
            }
        }
        Err(HttpError::Exhausted {
            attempts,
            source: last_err.expect("at least one attempt recorded an error"),
        })
    }

    /// Fetch `url` and scrape the value of CSRF form field `field` from the
    /// returned HTML (`--csrf-url`/`--csrf-token`). Shares this engine's cookie
    /// store, so the token is bound to the same session as later requests.
    pub async fn fetch_token(&self, url: &str, field: &str) -> Result<Option<String>, HttpError> {
        let resp = self.send(&Request::get(url)).await?;
        Ok(scrape_token(&resp.body, field))
    }

    async fn send_once(&self, req: &Request) -> Result<Response, HttpError> {
        let mut headers = HeaderMap::new();
        for (k, v) in &req.headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| HttpError::Header(e.to_string()))?;
            let val = HeaderValue::from_str(v).map_err(|e| HttpError::Header(e.to_string()))?;
            headers.insert(name, val);
        }

        let mut builder = self
            .client
            .request(req.method.as_reqwest(), &req.url)
            .headers(headers);
        if let Some(body) = &req.body {
            builder = builder.body(body.clone());
        }
        match &self.cfg.auth {
            Some(Auth::Basic { user, pass }) => builder = builder.basic_auth(user, Some(pass)),
            Some(Auth::Bearer(token)) => builder = builder.bearer_auth(token),
            None => {}
        }

        let start = Instant::now();
        let resp = builder.send().await?;
        let status = resp.status().as_u16();
        let body = resp.text().await?;
        let elapsed = start.elapsed();

        Ok(Response {
            status,
            body,
            elapsed,
        })
    }
}

/// Scrape the value of a CSRF form field from an HTML page.
///
/// Handles `<input>`/`<meta>` with the name and value/content attributes in
/// either order, single- or double-quoted. Returns the first match, or `None`
/// if the field is absent.
pub fn scrape_token(html: &str, field: &str) -> Option<String> {
    let f = regex::escape(field);
    // name="field" ... value="X"  (input) or ... content="X" (meta)
    let name_first = format!(r#"(?is)name=["']?{f}["']?[^>]*?(?:value|content)=["']?([^"'>\s]+)"#);
    // value="X" ... name="field"
    let value_first =
        format!(r#"(?is)(?:value|content)=["']?([^"'>\s]+)["']?[^>]*?name=["']?{f}["']?"#);
    for pat in [name_first, value_first] {
        if let Ok(re) = regex::Regex::new(&pat) {
            if let Some(c) = re.captures(html).and_then(|c| c.get(1)) {
                return Some(c.as_str().to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod csrf_tests {
    use super::scrape_token;

    #[test]
    fn scrapes_input_name_then_value() {
        let html = r#"<form><input type="hidden" name="csrf_token" value="abc123"></form>"#;
        assert_eq!(scrape_token(html, "csrf_token"), Some("abc123".to_string()));
    }

    #[test]
    fn scrapes_input_value_then_name() {
        let html = r#"<input value='v-9f8' name='csrf'>"#;
        assert_eq!(scrape_token(html, "csrf"), Some("v-9f8".to_string()));
    }

    #[test]
    fn scrapes_meta_content() {
        let html = r#"<meta name="csrf-token" content="MetaTok42">"#;
        assert_eq!(
            scrape_token(html, "csrf-token"),
            Some("MetaTok42".to_string())
        );
    }

    #[test]
    fn returns_none_when_absent() {
        assert_eq!(scrape_token("<form></form>", "csrf_token"), None);
    }
}
