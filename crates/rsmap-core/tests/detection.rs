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
        auth: None,
        http2_prior_knowledge: false,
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
        tamper: Vec::new(),
        union_cols_max: 5,
    }
}

struct BooleanResponder;
impl Respond for BooleanResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        // Active MySQL fingerprint probes (see mysql::fingerprint_probes):
        // genuinely evaluate them, rather than falling through to the
        // generic 1=2/'a'='b' check, which would make this mock a false
        // positive for any engine (the real bug an earlier, now-removed
        // probe had — found by live-testing against PostgreSQL/MSSQL).
        let truthy = if id.contains("CONNECTION_ID()=CONNECTION_ID()") {
            true
        } else if id.contains("CONNECTION_ID()=0") {
            false
        } else if id.contains("LENGTH(@@version)>0") {
            true
        } else if id.contains("LENGTH(@@version)<0") {
            false
        } else {
            !(id.contains("1=2") || id.contains("'a'='b'"))
        };
        if truthy {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        } else {
            ResponseTemplate::new(200).set_body_string(NOT_FOUND)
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

/// Emulates a generic (non-MySQL) engine: true/false diverges on plain `1=2`
/// so boolean-blind still confirms the point, but every MySQL-specific
/// active-fingerprint probe (`CONNECTION_ID()`, `LENGTH(@@version)`) is an
/// undefined function/syntax error on both its true and false variant, so
/// neither probe diverges — exactly how PostgreSQL and MSSQL actually behave
/// (verified live). `dbms` must come back `None`, not a false `MySql`.
struct GenericNonMySqlResponder;
impl Respond for GenericNonMySqlResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        if id.contains("CONNECTION_ID()") || id.contains("LENGTH(@@version)") {
            return ResponseTemplate::new(200).set_body_string("Database error: no such function");
        }
        if id.contains("1=2") || id.contains("'a'='b'") {
            ResponseTemplate::new(200).set_body_string(NOT_FOUND)
        } else {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        }
    }
}

#[tokio::test]
async fn boolean_blind_on_non_mysql_engine_does_not_misreport_mysql() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(GenericNonMySqlResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind], 5);
    let report = run(&ctx).await.unwrap();

    assert!(report.is_vulnerable(), "expected a boolean-blind finding");
    let p = &report.points[0];
    assert_eq!(p.technique, Technique::BooleanBlind);
    assert_eq!(
        p.dbms, None,
        "no active probe diverged, so the DBMS must be unknown, not a guessed MySql"
    );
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

/// Regression test: detection's structured error-based probe used to send
/// only MySQL's extractvalue/updatexml payloads, regardless of the real
/// back-end — so error-based detection could never succeed against a
/// non-MySQL target via that path. This emulates PostgreSQL's real response
/// to the CAST-based probe `Dialect::error_payloads` builds for it.
struct PgErrorResponder;
impl Respond for PgErrorResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        if id.contains("CAST") && id.contains("AS INT") {
            return ResponseTemplate::new(200).set_body_string(
                "Database error: invalid input syntax for type integer: \"~PostgreSQL~\"",
            );
        }
        if id.contains('\'') || id.contains('"') {
            return ResponseTemplate::new(200)
                .set_body_string("Database error: syntax error at or near \"'\"");
        }
        ResponseTemplate::new(200).set_body_string(WELCOME)
    }
}

#[tokio::test]
async fn detects_error_based_and_fingerprints_postgres() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(PgErrorResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::Error], 5);
    let report = run(&ctx).await.unwrap();

    assert!(report.is_vulnerable(), "expected an error-based finding");
    let p = &report.points[0];
    assert_eq!(p.technique, Technique::Error);
    assert_eq!(p.dbms, Some(Dbms::PostgreSql));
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

/// Regression test: detection's time-based probe used to send only MySQL's
/// `SLEEP`-based payloads, so it could never confirm time-based blind on a
/// back-end with no `SLEEP` function at all — found live against MSSQL,
/// where a stacked `WAITFOR` is the only way to delay.
struct MsSqlStackedTimeResponder;
impl Respond for MsSqlStackedTimeResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        if id.contains("WAITFOR DELAY") {
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(1200))
                .set_body_string(WELCOME)
        } else {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        }
    }
}

#[tokio::test]
async fn detects_mssql_stacked_time_based_blind() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(MsSqlStackedTimeResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::TimeBlind], 1);
    let report = run(&ctx).await.unwrap();

    assert!(report.is_vulnerable(), "expected a time-based finding");
    let p = &report.points[0];
    assert_eq!(p.technique, Technique::TimeBlind);
    assert_eq!(p.dbms, Some(Dbms::MsSql));
}

struct UnionResponder;
impl Respond for UnionResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        if id.contains("UNION") {
            // A real reflected row sits inside the normal page template, not
            // a raw dump of the query — baseline-similarity is what tells a
            // genuine reflection apart from the marker merely being echoed
            // inside a DB error (see `marker_reflected`'s doc comment).
            ResponseTemplate::new(200).set_body_string(format!("{WELCOME} marker={id}"))
        } else {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        }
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
        auth: None,
        http2_prior_knowledge: false,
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
        tamper: Vec::new(),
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
        auth: None,
        http2_prior_knowledge: false,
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
        tamper: Vec::new(),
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
