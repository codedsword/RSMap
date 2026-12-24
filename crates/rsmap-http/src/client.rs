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
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub elapsed: Duration,
}

impl Response {
    /// Length of the body in bytes.
    pub fn content_length(&self) -> usize {
        self.body.len()
    }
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
    /// Optional proxy URL (`--proxy`), e.g. `http://127.0.0.1:8080`.
    pub proxy: Option<String>,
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
        let _permit = self.sem.acquire().await.expect("semaphore never closed");
        if !self.cfg.delay.is_zero() {
            tokio::time::sleep(self.cfg.delay).await;
        }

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

        let start = Instant::now();
        let resp = builder.send().await?;
        let status = resp.status().as_u16();
        let resp_headers = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let body = resp.text().await?;
        let elapsed = start.elapsed();

        Ok(Response {
            status,
            headers: resp_headers,
            body,
            elapsed,
        })
    }
}
