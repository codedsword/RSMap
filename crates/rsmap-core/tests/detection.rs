//! End-to-end detection tests against a mock HTTP server. No real target is
//! ever contacted: `wiremock` serves a vulnerable-looking endpoint on
//! localhost tailored to each technique.

use std::time::Duration;

use rsmap_core::detect::{run, DetectCtx, MatchOpts};
use rsmap_core::model::Technique;
use rsmap_core::parse::{target_from_args, TargetArgs};
use rsmap_core::Dbms;
use rsmap_http::{Engine, EngineConfig};
use wiremock::{Respond, ResponseTemplate};

const WELCOME: &str = "<html><body>Welcome back, valued user. Your dashboard \
    has twelve new notifications, three pending invoices, and a long list of \
    recent activity entries spanning many lines of ordinary page content.\
    </body></html>";
const NOT_FOUND: &str = "<html><body>No such user.</body></html>";

/// Decode the `id` query parameter from a mock request.
fn id_of(req: &wiremock::Request) -> String {
    req.url
        .query_pairs()
        .find(|(k, _)| k == "id")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn make_ctx(uri: &str, techniques: Vec<Technique>, time_sec: u32) -> DetectCtx {
    let args = TargetArgs {
        url: Some(format!("{uri}/vuln?id=1")),
        ..Default::default()
    };
    let target = target_from_args(&args).unwrap();
    let cfg = EngineConfig {
        concurrency: 4,
        timeout: Duration::from_secs(10),
        retries: 1,
        delay: Duration::ZERO,
        follow_redirects: true,
        user_agent: "RSMap-test".to_string(),
        proxy: None,
    };
    DetectCtx {
        engine: Engine::new(cfg).unwrap(),
        target,
        techniques,
        forced_dbms: None,
        level: 1,
        risk: 1,
        time_sec,
        match_opts: MatchOpts::default(),
        union_cols_max: 5,
    }
}

struct BooleanResponder;
impl Respond for BooleanResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        if id.contains("1=2") || id.contains("'a'='b'") {
            ResponseTemplate::new(200).set_body_string(NOT_FOUND)
        } else {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        }
    }
}

#[tokio::test]
async fn detects_boolean_blind() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(BooleanResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind], 5);
    let report = run(&ctx).await.unwrap();

    assert!(report.is_vulnerable(), "expected a boolean-blind finding");
    let p = &report.points[0];
    assert_eq!(p.technique, Technique::BooleanBlind);
    assert_eq!(p.parameter, "id");
    assert_eq!(p.dbms, Some(Dbms::MySql));
}

struct ErrorResponder;
impl Respond for ErrorResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        if id.contains('\'') || id.contains('"') {
            ResponseTemplate::new(200).set_body_string(
                "You have an error in your SQL syntax; check the manual that \
                 corresponds to your MySQL server version for the right syntax",
            )
        } else {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        }
    }
}

#[tokio::test]
async fn detects_error_based_and_fingerprints_mysql() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(ErrorResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::Error], 5);
    let report = run(&ctx).await.unwrap();

    assert!(report.is_vulnerable(), "expected an error-based finding");
    let p = &report.points[0];
    assert_eq!(p.technique, Technique::Error);
    assert_eq!(p.dbms, Some(Dbms::MySql));
}

struct TimeResponder;
impl Respond for TimeResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        if id.contains("SLEEP") {
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(1200))
                .set_body_string(WELCOME)
        } else {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        }
    }
}

#[tokio::test]
async fn detects_time_based_blind() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(TimeResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::TimeBlind], 1);
    let report = run(&ctx).await.unwrap();

    assert!(report.is_vulnerable(), "expected a time-based finding");
    let p = &report.points[0];
    assert_eq!(p.technique, Technique::TimeBlind);
    assert_eq!(p.dbms, Some(Dbms::MySql));
}

struct UnionResponder;
impl Respond for UnionResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        ResponseTemplate::new(200).set_body_string(format!("<html>row: {id}</html>"))
    }
}

#[tokio::test]
async fn detects_union_query() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(UnionResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::Union], 5);
    let report = run(&ctx).await.unwrap();

    assert!(report.is_vulnerable(), "expected a UNION finding");
    let p = &report.points[0];
    assert_eq!(p.technique, Technique::Union);
    assert_eq!(p.parameter, "id");
}

struct HeaderBooleanResponder;
impl Respond for HeaderBooleanResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let h = req
            .headers
            .get("x-user-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if h.contains("1=2") || h.contains("'a'='b'") {
            ResponseTemplate::new(200).set_body_string(NOT_FOUND)
        } else {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        }
    }
}

#[tokio::test]
async fn detects_header_injection_at_level_three() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(HeaderBooleanResponder)
        .mount(&server)
        .await;

    // A custom header carries the injectable value; GET param gives a baseline.
    let args = TargetArgs {
        url: Some(format!("{}/vuln?id=1", server.uri())),
        headers: vec!["X-User-Id: 1".to_string()],
        ..Default::default()
    };
    let target = target_from_args(&args).unwrap();
    let cfg = EngineConfig {
        concurrency: 4,
        timeout: Duration::from_secs(10),
        retries: 1,
        delay: Duration::ZERO,
        follow_redirects: true,
        user_agent: "RSMap-test".to_string(),
        proxy: None,
    };
    let ctx = DetectCtx {
        engine: Engine::new(cfg).unwrap(),
        target,
        techniques: vec![Technique::BooleanBlind],
        forced_dbms: None,
        level: 3, // Header place is only in scope at level >= 3.
        risk: 1,
        time_sec: 5,
        match_opts: MatchOpts::default(),
        union_cols_max: 5,
    };

    let report = run(&ctx).await.unwrap();
    assert!(report.is_vulnerable(), "expected a header-based finding");
    let p = report
        .points
        .iter()
        .find(|p| p.parameter == "X-User-Id")
        .expect("X-User-Id should be the injectable parameter");
    assert_eq!(p.place, rsmap_core::model::Place::Header);
    assert_eq!(p.technique, Technique::BooleanBlind);
}

#[tokio::test]
async fn header_not_tested_below_level_three() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(HeaderBooleanResponder)
        .mount(&server)
        .await;

    let args = TargetArgs {
        url: Some(format!("{}/vuln?id=1", server.uri())),
        headers: vec!["X-User-Id: 1".to_string()],
        ..Default::default()
    };
    let target = target_from_args(&args).unwrap();
    let cfg = EngineConfig {
        concurrency: 4,
        timeout: Duration::from_secs(10),
        retries: 1,
        delay: Duration::ZERO,
        follow_redirects: true,
        user_agent: "RSMap-test".to_string(),
        proxy: None,
    };
    let ctx = DetectCtx {
        engine: Engine::new(cfg).unwrap(),
        target,
        techniques: vec![Technique::BooleanBlind],
        forced_dbms: None,
        level: 1, // Below 3: the header must not be probed.
        risk: 1,
        time_sec: 5,
        match_opts: MatchOpts::default(),
        union_cols_max: 5,
    };

    let report = run(&ctx).await.unwrap();
    assert!(
        !report.points.iter().any(|p| p.parameter == "X-User-Id"),
        "header must not be tested below level 3"
    );
}

#[tokio::test]
async fn clean_endpoint_reports_nothing() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(WELCOME))
        .mount(&server)
        .await;

    let ctx = make_ctx(
        &server.uri(),
        vec![
            Technique::BooleanBlind,
            Technique::Error,
            Technique::Union,
            Technique::TimeBlind,
        ],
        1,
    );
    let report = run(&ctx).await.unwrap();
    assert!(!report.is_vulnerable(), "static page must not be flagged");
}
