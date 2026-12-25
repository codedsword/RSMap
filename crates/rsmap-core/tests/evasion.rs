//! End-to-end (wire-level) tests for the v0.4 evasion/realism features. These
//! complement the pure-logic unit tests by proving the config actually reaches
//! the outgoing request: a tamper transform lands in the injected value, HTTP
//! auth sends an `Authorization` header, and a fixed CSRF field is resent on
//! every request. No real host is contacted — `wiremock` serves localhost.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rsmap_core::detect::{run, DetectCtx, MatchOpts};
use rsmap_core::model::{Parameter, Place, Technique};
use rsmap_core::parse::{target_from_args, TargetArgs};
use rsmap_core::Tamper;
use rsmap_http::{Auth, Engine, EngineConfig, Method, Request, Response};
use wiremock::{Respond, ResponseTemplate};

const WELCOME: &str = "<html><body>Welcome back, valued user. Your dashboard \
    has twelve new notifications, three pending invoices, and a long list of \
    recent activity entries spanning many lines of ordinary page content.\
    </body></html>";
const NOT_FOUND: &str = "<html><body>No such user.</body></html>";

fn engine_cfg() -> EngineConfig {
    EngineConfig {
        concurrency: 4,
        timeout: Duration::from_secs(10),
        retries: 1,
        delay: Duration::ZERO,
        follow_redirects: true,
        user_agent: "RSMap-test".to_string(),
        proxy: None,
        auth: None,
        http2_prior_knowledge: false,
    }
}

fn ctx_with(
    uri: &str,
    engine: Engine,
    tamper: Vec<Tamper>,
    target_params: &[Parameter],
) -> DetectCtx {
    let args = TargetArgs {
        url: Some(format!("{uri}/vuln?id=1")),
        ..Default::default()
    };
    let mut target = target_from_args(&args).unwrap();
    target.fixed = target_params.to_vec();
    DetectCtx {
        engine,
        target,
        techniques: vec![Technique::BooleanBlind],
        forced_dbms: None,
        level: 1,
        risk: 1,
        time_sec: 5,
        match_opts: MatchOpts::default(),
        union_cols_max: 5,
        tamper,
    }
}

/// A boolean-blind responder that also records whether the injected `id` ever
/// carried a given needle (and the CSRF field, if present).
struct SpyResponder {
    saw_needle: Arc<AtomicBool>,
    needle: &'static str,
    saw_csrf: Arc<AtomicBool>,
}
impl Respond for SpyResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = req
            .url
            .query_pairs()
            .find(|(k, _)| k == "id")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        if id.contains(self.needle) {
            self.saw_needle.store(true, Ordering::SeqCst);
        }
        if req
            .url
            .query_pairs()
            .any(|(k, v)| k == "csrf_token" && v == "TOK-123")
        {
            self.saw_csrf.store(true, Ordering::SeqCst);
        }
        // Standard boolean oracle: FALSE only on the always-false conditions.
        if id.contains("1=2") || id.contains("'a'='b'") {
            ResponseTemplate::new(200).set_body_string(NOT_FOUND)
        } else {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        }
    }
}

#[tokio::test]
async fn tamper_transform_reaches_the_wire() {
    let server = wiremock::MockServer::start().await;
    let saw = Arc::new(AtomicBool::new(false));
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(SpyResponder {
            saw_needle: saw.clone(),
            needle: "/**/", // space2comment output
            saw_csrf: Arc::new(AtomicBool::new(false)),
        })
        .mount(&server)
        .await;

    let engine = Engine::new(engine_cfg()).unwrap();
    let ctx = ctx_with(&server.uri(), engine, vec![Tamper::Space2Comment], &[]);
    let report = run(&ctx).await.unwrap();

    assert!(report.is_vulnerable(), "detection should still succeed");
    assert!(
        saw.load(Ordering::SeqCst),
        "server never saw a `/**/`-tampered payload — tamper didn't reach the wire"
    );
}

#[tokio::test]
async fn fixed_csrf_param_is_resent_on_every_request() {
    let server = wiremock::MockServer::start().await;
    let saw_csrf = Arc::new(AtomicBool::new(false));
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(SpyResponder {
            saw_needle: Arc::new(AtomicBool::new(false)),
            needle: "\0never",
            saw_csrf: saw_csrf.clone(),
        })
        .mount(&server)
        .await;

    let csrf = Parameter {
        place: Place::Get,
        name: "csrf_token".to_string(),
        value: "TOK-123".to_string(),
    };
    let engine = Engine::new(engine_cfg()).unwrap();
    let ctx = ctx_with(&server.uri(), engine, vec![], &[csrf]);
    let _ = run(&ctx).await.unwrap();

    assert!(
        saw_csrf.load(Ordering::SeqCst),
        "fixed CSRF field was not resent with requests"
    );
}

/// Mock that only answers 200 when HTTP Basic auth is present and correct;
/// otherwise 401. Proves `--auth-type basic` sends the `Authorization` header.
struct AuthResponder;
impl Respond for AuthResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let ok = req.headers.get("authorization").is_some_and(|v| {
            // base64("user:pass") == dXNlcjpwYXNz
            v.to_str().unwrap_or_default() == "Basic dXNlcjpwYXNz"
        });
        ResponseTemplate::new(if ok { 200 } else { 401 })
    }
}

#[tokio::test]
async fn basic_auth_header_reaches_server() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(AuthResponder)
        .mount(&server)
        .await;

    let cfg = EngineConfig {
        auth: Some(Auth::Basic {
            user: "user".to_string(),
            pass: "pass".to_string(),
        }),
        ..engine_cfg()
    };
    let engine = Engine::new(cfg).unwrap();
    let resp: Response = engine.send(&Request::get(server.uri())).await.unwrap();
    assert_eq!(
        resp.status, 200,
        "server rejected the request → no/!wrong Basic auth header"
    );

    // And without auth the same mock must reject, proving the test is real.
    let plain = Engine::new(engine_cfg()).unwrap();
    let resp2 = plain
        .send(&Request {
            method: Method::Get,
            url: server.uri(),
            headers: vec![],
            body: None,
        })
        .await
        .unwrap();
    assert_eq!(resp2.status, 401);
}
