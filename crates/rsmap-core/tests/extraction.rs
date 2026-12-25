//! End-to-end extraction/enumeration tests (v0.2) against mock HTTP oracles.
//!
//! No real target is contacted. Each `wiremock` responder emulates a vulnerable
//! endpoint for one technique by *actually interpreting* the SQL RSMap
//! generates — a boolean oracle evaluates our `ASCII(SUBSTRING(...))` /
//! `LENGTH(...)` probes against a tiny in-memory dataset, a UNION responder
//! reflects the requested expression, and an error responder surfaces it in a
//! DBMS error — so the retrieval engine is driven exactly as against a real DB.

use std::time::Duration;

use regex::Regex;
use rsmap_core::detect::{DetectCtx, MatchOpts};
use rsmap_core::enumerate::EnumRequest;
use rsmap_core::model::Technique;
use rsmap_core::parse::{target_from_args, TargetArgs};
use rsmap_core::Dbms;
use rsmap_http::{Engine, EngineConfig};
use wiremock::{Respond, ResponseTemplate};

const WELCOME: &str = "<html><body>Welcome back. Your account dashboard shows \
    recent orders, pending shipments, and a long tail of ordinary page content \
    that keeps the true page comfortably similar to the baseline.</body></html>";
const NOT_FOUND: &str = "<html><body>No record.</body></html>";

const BANNER: &str = "5.7.42";
const CURRENT_DB: &str = "shopdb";

/// Internal retrieval markers (mirrors `extract.rs`; part of its wire protocol).
const MARK_PRE: &str = "qQrSmp";
const MARK_POST: &str = "pMsRqQ";

fn id_of(req: &wiremock::Request) -> String {
    req.url
        .query_pairs()
        .find(|(k, _)| k == "id")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn make_ctx(uri: &str, techniques: Vec<Technique>) -> DetectCtx {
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
        time_sec: 1,
        match_opts: MatchOpts::default(),
        tamper: Vec::new(),
        union_cols_max: 3,
    }
}

// ---------------------------------------------------------------------------
// A tiny SQL "oracle" shared by the boolean responder.
// ---------------------------------------------------------------------------

/// Strip balanced outer parenthesis pairs from an expression.
fn strip_parens(s: &str) -> String {
    let mut s = s.trim().to_string();
    while s.starts_with('(') && matches_last(&s) {
        s = s[1..s.len() - 1].trim().to_string();
    }
    s
}

/// True when the first `(` of `s` is closed by its final character.
fn matches_last(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'(') {
        return false;
    }
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return i == bytes.len() - 1;
                }
            }
            _ => {}
        }
    }
    false
}

/// The value of a known scalar expression in our mock database.
///
/// Mock schema: database `shopdb` with tables `orders` and `users`; `users` has
/// columns `id int` and `name varchar(32)` holding rows (1, alice), (2, bob).
fn value_of(expr_raw: &str) -> Option<String> {
    let e = strip_parens(expr_raw);
    let limit = |n: &str| e.contains(&format!("LIMIT {n},1"));

    // A bare `SELECT <scalar>` (no FROM) is a user query over a scalar.
    if let Some(rest) = e.strip_prefix("SELECT ") {
        if !rest.contains(" FROM ") {
            return value_of(rest);
        }
    }

    // Plain scalars.
    if e == "@@version" {
        return Some(BANNER.to_string());
    }
    if e == "DATABASE()" {
        return Some(CURRENT_DB.to_string());
    }
    if e == "CURRENT_USER()" {
        return Some("root@localhost".to_string());
    }

    // Row counts.
    if e.contains("COUNT(*)") {
        // Every known relation here has two rows.
        return Some("2".to_string());
    }

    // information_schema row listings.
    if e.contains("information_schema.schemata") {
        if limit("0") {
            return Some("information_schema".to_string());
        }
        if limit("1") {
            return Some(CURRENT_DB.to_string());
        }
    }
    if e.contains("information_schema.tables") {
        if limit("0") {
            return Some("orders".to_string());
        }
        if limit("1") {
            return Some("users".to_string());
        }
    }
    if e.contains("information_schema.columns") {
        if limit("0") {
            return Some("id int".to_string());
        }
        if limit("1") {
            return Some("name varchar(32)".to_string());
        }
    }

    // A dumped row of shopdb.users (CONCAT_WS with the ~|~ separator). Honor
    // exactly the columns the engine requested, in order.
    if e.contains("CONCAT_WS") && e.contains("users") {
        let row: Option<(&str, &str)> = if limit("0") {
            Some(("1", "alice"))
        } else if limit("1") {
            Some(("2", "bob"))
        } else {
            None
        };
        if let Some((id, name)) = row {
            let col_re = Regex::new(r"IFNULL\(`([^`]+)`").unwrap();
            let fields: Vec<&str> = col_re
                .captures_iter(&e)
                .map(|c| match &c[1] {
                    "id" => id,
                    "name" => name,
                    _ => "",
                })
                .collect();
            return Some(fields.join("~|~"));
        }
    }

    None
}

/// Decide whether an injected boolean condition is true against the oracle.
fn truthy(id: &str) -> bool {
    // A trailing PostgreSQL `::text` cast (see `Dialect::length`'s doc
    // comment), or MSSQL's `CAST(expr AS NVARCHAR(4000))` wrapper (see
    // `Dialect::char_code_at`'s doc comment), isn't part of the expression
    // `value_of` understands.
    let strip_cast = |s: &str| -> String {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix("CAST(") {
            if let Some(as_pos) = rest.rfind(" AS ") {
                return rest[..as_pos].to_string();
            }
        }
        s.trim_end_matches("::text").to_string()
    };

    // ASCII(SUBSTRING((expr),pos,1)) > n (MySQL/MSSQL comma form).
    let char_re = Regex::new(r"ASCII\(SUBSTRING\((.*),(\d+),1\)\)>(-?\d+)").unwrap();
    if let Some(c) = char_re.captures(id) {
        let v = value_of(&strip_cast(&c[1])).unwrap_or_default();
        let pos: usize = c[2].parse().unwrap();
        let n: i64 = c[3].parse().unwrap();
        let code = v.as_bytes().get(pos - 1).map(|b| *b as i64).unwrap_or(0);
        return code > n;
    }
    // ASCII(SUBSTRING(expr FROM pos FOR 1)) > n (PostgreSQL/SQL-standard form).
    let char_re_from = Regex::new(r"ASCII\(SUBSTRING\((.*) FROM (\d+) FOR 1\)\)>(-?\d+)").unwrap();
    if let Some(c) = char_re_from.captures(id) {
        let v = value_of(&strip_cast(&c[1])).unwrap_or_default();
        let pos: usize = c[2].parse().unwrap();
        let n: i64 = c[3].parse().unwrap();
        let code = v.as_bytes().get(pos - 1).map(|b| *b as i64).unwrap_or(0);
        return code > n;
    }
    // LENGTH(expr) <op> n (MySQL/PostgreSQL/Oracle/SQLite) or LEN(expr) (MSSQL).
    let len_re = Regex::new(r"(?:LENGTH|LEN)\((.*)\)([<>])(-?\d+)").unwrap();
    if let Some(c) = len_re.captures(id) {
        let v = value_of(&strip_cast(&c[1])).unwrap_or_default();
        let len = v.len() as i64;
        let n: i64 = c[3].parse().unwrap();
        return if &c[2] == ">" { len > n } else { len < n };
    }
    // Fingerprint / plain boolean fallback.
    if id.contains("1=2") || id.contains("'a'='b'") {
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// UNION reflection
// ---------------------------------------------------------------------------

struct UnionResponder;
impl Respond for UnionResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        // Retrieval: CONCAT(<pre_hex>,(expr),<post_hex>) — compute & reflect.
        let pre_hex = "0x715172536d70";
        let post_hex = "0x704d73527151";
        if let (Some(a), Some(b)) = (id.find(pre_hex), id.find(post_hex)) {
            // Between the markers sits ",(expr),"; strip the commas and the one
            // wrapping parenthesis pair the engine adds.
            let seg = id[a + pre_hex.len()..b].trim().trim_matches(',').trim();
            let expr = strip_parens(seg);
            let val = value_of(&expr).unwrap_or_default();
            return ResponseTemplate::new(200)
                .set_body_string(format!("<html>col: {MARK_PRE}{val}{MARK_POST}</html>"));
        }
        // Establish: literal marker probe — reflect the marker.
        if let Some(m) = Regex::new(r"rSmAp[0-9a-f]{8}").unwrap().find(&id) {
            // A real reflected row sits inside the normal page template, not
            // a bare dump of the marker — baseline-similarity is what tells
            // a genuine reflection apart from the marker merely being echoed
            // inside a DB error (see `marker_reflected`'s doc comment).
            return ResponseTemplate::new(200)
                .set_body_string(format!("{WELCOME} row: {}", m.as_str()));
        }
        // Fingerprint boolean probes.
        if id.contains("1=2") {
            return ResponseTemplate::new(200).set_body_string(NOT_FOUND);
        }
        ResponseTemplate::new(200).set_body_string(WELCOME)
    }
}

#[tokio::test]
async fn union_retrieves_banner() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(UnionResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::Union]);
    let req = EnumRequest {
        banner: true,
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    assert_eq!(report.strategy.as_deref(), Some("UNION query"));
    assert_eq!(report.banner.as_deref(), Some(BANNER));
}

/// Regression test: on a real PostgreSQL 16+ target, a bare `0x...` literal
/// (MySQL's marker form, used unconditionally before this fix) is parsed as
/// PG16's new hex *integer* literal — not a byte string — so the marker text
/// never appears in the page and retrieval silently returns nothing. This
/// mock speaks PostgreSQL's real wrapping shape instead: quoted markers,
/// `CONCAT(...)` (PG supports it variadic, unlike Oracle).
struct PgUnionResponder;
impl Respond for PgUnionResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        const PRE: &str = "CONCAT('qQrSmp',(";
        const POST: &str = "),'pMsRqQ')";
        if let Some(start) = id.find(PRE) {
            let after = start + PRE.len();
            if let Some(end_rel) = id[after..].find(POST) {
                let expr = &id[after..after + end_rel];
                let val = value_of(expr).unwrap_or_default();
                return ResponseTemplate::new(200)
                    .set_body_string(format!("<html>col: {MARK_PRE}{val}{MARK_POST}</html>"));
            }
        }
        if let Some(m) = Regex::new(r"rSmAp[0-9a-f]{8}").unwrap().find(&id) {
            // A real reflected row sits inside the normal page template, not
            // a bare dump of the marker — baseline-similarity is what tells
            // a genuine reflection apart from the marker merely being echoed
            // inside a DB error (see `marker_reflected`'s doc comment).
            return ResponseTemplate::new(200)
                .set_body_string(format!("{WELCOME} row: {}", m.as_str()));
        }
        if id.contains("1=2") {
            return ResponseTemplate::new(200).set_body_string(NOT_FOUND);
        }
        ResponseTemplate::new(200).set_body_string(WELCOME)
    }
}

/// Regression test: Oracle's `CONCAT` takes exactly two arguments (ORA-00909
/// on three), so its wrapping must use `||` instead — never reached before
/// this fix, since `retrieve_union` always emitted a 3-argument `CONCAT`.
struct OracleUnionResponder;
impl Respond for OracleUnionResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        const PRE: &str = "'qQrSmp'||(";
        const POST: &str = ")||'pMsRqQ'";
        if let Some(start) = id.find(PRE) {
            let after = start + PRE.len();
            if let Some(end_rel) = id[after..].find(POST) {
                let expr = &id[after..after + end_rel];
                let val = value_of(expr).unwrap_or_default();
                return ResponseTemplate::new(200)
                    .set_body_string(format!("<html>col: {MARK_PRE}{val}{MARK_POST}</html>"));
            }
        }
        if let Some(m) = Regex::new(r"rSmAp[0-9a-f]{8}").unwrap().find(&id) {
            // A real reflected row sits inside the normal page template, not
            // a bare dump of the marker — baseline-similarity is what tells
            // a genuine reflection apart from the marker merely being echoed
            // inside a DB error (see `marker_reflected`'s doc comment).
            return ResponseTemplate::new(200)
                .set_body_string(format!("{WELCOME} row: {}", m.as_str()));
        }
        if id.contains("1=2") {
            return ResponseTemplate::new(200).set_body_string(NOT_FOUND);
        }
        ResponseTemplate::new(200).set_body_string(WELCOME)
    }
}

#[tokio::test]
async fn union_retrieves_value_postgres() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(PgUnionResponder)
        .mount(&server)
        .await;

    // --sql-query drives a known mock-recognized expression directly, so
    // this test isolates the wrapping mechanism from Oracle/PG-specific
    // banner() SQL (covered separately by dialect.rs's own unit tests).
    let mut ctx = make_ctx(&server.uri(), vec![Technique::Union]);
    ctx.forced_dbms = Some(Dbms::PostgreSql);
    let req = EnumRequest {
        sql_query: Some("SELECT @@version".to_string()),
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    assert_eq!(report.strategy.as_deref(), Some("UNION query"));
    let (_, v) = report.sql_query.expect("expected a sql-query result");
    assert_eq!(v.as_deref(), Some(BANNER));
}

#[tokio::test]
async fn union_retrieves_value_oracle() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(OracleUnionResponder)
        .mount(&server)
        .await;

    let mut ctx = make_ctx(&server.uri(), vec![Technique::Union]);
    ctx.forced_dbms = Some(Dbms::Oracle);
    let req = EnumRequest {
        sql_query: Some("SELECT @@version".to_string()),
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    assert_eq!(report.strategy.as_deref(), Some("UNION query"));
    let (_, v) = report.sql_query.expect("expected a sql-query result");
    assert_eq!(v.as_deref(), Some(BANNER));
}

// ---------------------------------------------------------------------------
// Boolean-blind
// ---------------------------------------------------------------------------

struct BooleanResponder;
impl Respond for BooleanResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        if truthy(&id) {
            ResponseTemplate::new(200).set_body_string(WELCOME)
        } else {
            ResponseTemplate::new(200).set_body_string(NOT_FOUND)
        }
    }
}

#[tokio::test]
async fn boolean_blind_retrieves_current_db() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(BooleanResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind]);
    let req = EnumRequest {
        current_db: true,
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    assert_eq!(report.strategy.as_deref(), Some("boolean-based blind"));
    assert_eq!(report.dbms, Some(Dbms::MySql));
    assert_eq!(report.current_db.as_deref(), Some(CURRENT_DB));
}

#[tokio::test]
async fn boolean_blind_enumerates_databases() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(BooleanResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind]);
    let req = EnumRequest {
        dbs: true,
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    let dbs = report.dbs.expect("expected a database list");
    assert_eq!(
        dbs,
        vec!["information_schema".to_string(), CURRENT_DB.to_string()]
    );
}

#[tokio::test]
async fn boolean_blind_enumerates_tables() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(BooleanResponder)
        .mount(&server)
        .await;

    // No -D: the current database is resolved, then its tables enumerated.
    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind]);
    let req = EnumRequest {
        tables: true,
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    assert_eq!(report.tables.len(), 1);
    let (db, tables) = &report.tables[0];
    assert_eq!(db, CURRENT_DB);
    assert_eq!(tables, &vec!["orders".to_string(), "users".to_string()]);
}

#[tokio::test]
async fn boolean_blind_enumerates_columns_and_dumps_table() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(BooleanResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind]);
    let req = EnumRequest {
        columns: true,
        dump: true,
        db: Some(CURRENT_DB.to_string()),
        table: Some("users".to_string()),
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    // Columns were enumerated with names and types.
    assert_eq!(report.columns.len(), 1);
    let tc = &report.columns[0];
    assert_eq!(tc.db, CURRENT_DB);
    assert_eq!(tc.table, "users");
    assert_eq!(
        tc.columns,
        vec![
            ("id".to_string(), "int".to_string()),
            ("name".to_string(), "varchar(32)".to_string()),
        ]
    );

    // The table was dumped row by row.
    let dump = report.dump.expect("expected a dump");
    assert_eq!(dump.columns, vec!["id".to_string(), "name".to_string()]);
    assert_eq!(
        dump.rows,
        vec![
            vec![Some("1".to_string()), Some("alice".to_string())],
            vec![Some("2".to_string()), Some("bob".to_string())],
        ]
    );
}

#[tokio::test]
async fn boolean_blind_dumps_explicit_columns() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(BooleanResponder)
        .mount(&server)
        .await;

    // -C restricts the dump to a single named column.
    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind]);
    let req = EnumRequest {
        dump: true,
        db: Some(CURRENT_DB.to_string()),
        table: Some("users".to_string()),
        cols: Some(vec!["name".to_string()]),
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    let dump = report.dump.expect("expected a dump");
    assert_eq!(dump.columns, vec!["name".to_string()]);
    // Only the requested column is retrieved.
    assert_eq!(
        dump.rows,
        vec![
            vec![Some("alice".to_string())],
            vec![Some("bob".to_string())],
        ]
    );
}

#[tokio::test]
async fn union_runs_sql_query() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(UnionResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::Union]);
    let req = EnumRequest {
        sql_query: Some("SELECT @@version".to_string()),
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    let (q, v) = report.sql_query.expect("expected a sql-query result");
    assert_eq!(q, "SELECT @@version");
    assert_eq!(v.as_deref(), Some(BANNER));
}

/// Regression test: PostgreSQL's `LENGTH`/`SUBSTRING` have no numeric
/// overload (every other back-end here implicitly converts), so reading a
/// *numeric* value — a row count, exactly what `dump_count`/`columns_count`
/// etc. are — through the boolean-blind channel errored outright on a real
/// PostgreSQL target: "function length(bigint) does not exist". UNION/error
/// retrieval never hit this (their own wrapping casts to text already),
/// which is why it went undetected until a live run forced boolean-blind.
#[tokio::test]
async fn boolean_blind_retrieves_numeric_value_postgres() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(BooleanResponder)
        .mount(&server)
        .await;

    let mut ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind]);
    ctx.forced_dbms = Some(Dbms::PostgreSql);
    let req = EnumRequest {
        sql_query: Some("SELECT COUNT(*) FROM users".to_string()),
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    assert_eq!(report.strategy.as_deref(), Some("boolean-based blind"));
    let (_, v) = report.sql_query.expect("expected a sql-query result");
    assert_eq!(v.as_deref(), Some("2"));
}

#[tokio::test]
async fn boolean_blind_sql_shell_runs_queries() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(BooleanResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind]);
    let queries = vec![
        "SELECT DATABASE()".to_string(),
        "   ".to_string(), // blank lines are skipped
        "SELECT @@version".to_string(),
        "exit".to_string(),
        "SELECT CURRENT_USER()".to_string(), // never reached
    ];
    let mut results: Vec<(String, Option<String>)> = Vec::new();
    let info = rsmap_core::enumerate::sql_shell(&ctx, None, queries, |q, v| {
        results.push((q.to_string(), v.map(|s| s.to_string())));
    })
    .await
    .unwrap();

    assert!(info.is_some(), "a retrieval channel should be established");
    assert_eq!(
        results,
        vec![
            (
                "SELECT DATABASE()".to_string(),
                Some(CURRENT_DB.to_string())
            ),
            ("SELECT @@version".to_string(), Some(BANNER.to_string())),
        ]
    );
}

// ---------------------------------------------------------------------------
// Error-based
// ---------------------------------------------------------------------------

struct ErrorResponder;
impl Respond for ErrorResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        // Mirrors real MySQL 8.0: the XPATH error echoes the *whole* computed
        // expression verbatim after the leading '~', including any '~' that
        // appears inside it (e.g. a multi-column dump row's `~|~` separator).
        const PRE: &str = "extractvalue(1,concat(0x7e,(";
        if let Some(start) = id.find(PRE) {
            let after = start + PRE.len();
            if let Some(end_rel) = id[after..].rfind(")))") {
                let expr = &id[after..after + end_rel];
                let val = value_of(expr).unwrap_or_default();
                return ResponseTemplate::new(200)
                    .set_body_string(format!("XPATH syntax error: '~{val}' in /app.php:12"));
            }
        }
        if id.contains("updatexml") || id.contains("floor(rand") {
            return ResponseTemplate::new(200)
                .set_body_string(format!("XPATH syntax error: '~{BANNER}'"));
        }
        ResponseTemplate::new(200).set_body_string(WELCOME)
    }
}

#[tokio::test]
async fn error_based_retrieves_banner() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(ErrorResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::Error]);
    let req = EnumRequest {
        banner: true,
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    assert_eq!(report.strategy.as_deref(), Some("error-based"));
    assert_eq!(report.banner.as_deref(), Some(BANNER));
}

/// Regression test: a multi-column dump row contains the `~|~` ROW_SEP
/// inside the error-surfaced value itself. The slicer must not mistake that
/// inner `~` for the closing delimiter and truncate after the first field
/// (found against a real MySQL 8.0 target; see `slice_error_value`).
#[tokio::test]
async fn error_based_dumps_full_multi_column_row() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(ErrorResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::Error]);
    let req = EnumRequest {
        dump: true,
        db: Some(CURRENT_DB.to_string()),
        table: Some("users".to_string()),
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    let dump = report.dump.expect("expected a dump");
    assert_eq!(
        dump.rows,
        vec![
            vec![Some("1".to_string()), Some("alice".to_string())],
            vec![Some("2".to_string()), Some("bob".to_string())],
        ]
    );
}

#[tokio::test]
async fn enumeration_without_injection_yields_no_strategy() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(WELCOME))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind]);
    let req = EnumRequest {
        banner: true,
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();
    assert!(report.strategy.is_none());
    assert!(!report.has_data());
}

// ---------------------------------------------------------------------------
// Error-based on a non-MySQL back-end (PostgreSQL)
// ---------------------------------------------------------------------------

/// Emulates PostgreSQL error-based extraction: a text→int cast payload makes
/// the server echo the wrapped value inside a PG `invalid input syntax` error.
struct PgErrorResponder;
impl Respond for PgErrorResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        if id.contains("CAST") && (id.contains("AS INT") || id.contains("::INT")) {
            // PG surfaces the bad value; the engine slices it from between
            // the two occurrences of the literal error mark.
            return ResponseTemplate::new(200).set_body_string(format!(
                "PostgreSQL query failed: ERROR: invalid input syntax for integer: \"qQsRmP{BANNER}qQsRmP\""
            ));
        }
        ResponseTemplate::new(200).set_body_string(WELCOME)
    }
}

#[tokio::test]
async fn error_based_retrieves_banner_postgres() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(PgErrorResponder)
        .mount(&server)
        .await;

    // Force the PostgreSQL dialect so its error pack (not MySQL's) is used.
    let mut ctx = make_ctx(&server.uri(), vec![Technique::Error]);
    ctx.forced_dbms = Some(Dbms::PostgreSql);
    let req = EnumRequest {
        banner: true,
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    assert_eq!(report.strategy.as_deref(), Some("error-based"));
    assert_eq!(report.dbms, Some(Dbms::PostgreSql));
    assert_eq!(report.banner.as_deref(), Some(BANNER));
}

// ---------------------------------------------------------------------------
// Time-blind via a stacked query (MSSQL)
// ---------------------------------------------------------------------------

/// Emulates MSSQL stacked-query time-blind: the probe terminates the original
/// statement and appends `;IF (cond) WAITFOR DELAY '0:0:N'`. The oracle
/// evaluates `cond` exactly as the boolean oracle does and delays the
/// response only when it is true.
struct MsSqlStackedTimeResponder;
impl Respond for MsSqlStackedTimeResponder {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let id = id_of(req);
        let re = Regex::new(r"IF \((.*)\) WAITFOR DELAY '0:0:\d+'").unwrap();
        if let Some(c) = re.captures(&id) {
            if truthy(&c[1]) {
                return ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(1200))
                    .set_body_string(WELCOME);
            }
        }
        ResponseTemplate::new(200).set_body_string(WELCOME)
    }
}

#[tokio::test]
async fn mssql_stacked_time_blind_retrieves_banner() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(MsSqlStackedTimeResponder)
        .mount(&server)
        .await;

    // Force MSSQL: its dialect has no inline conditional sleep, so establish
    // must fall back to the stacked-query WAITFOR path (confirm_time).
    let mut ctx = make_ctx(&server.uri(), vec![Technique::TimeBlind]);
    ctx.forced_dbms = Some(Dbms::MsSql);
    let req = EnumRequest {
        banner: true,
        ..Default::default()
    };
    let report = rsmap_core::run_enumeration(&ctx, &req, None).await.unwrap();

    assert_eq!(report.strategy.as_deref(), Some("time-based blind"));
    assert_eq!(report.dbms, Some(Dbms::MsSql));
    assert_eq!(report.banner.as_deref(), Some(BANNER));
}

// ---------------------------------------------------------------------------
// Retrieval cache (v0.5): a repeated scalar read is served from memory, so the
// expensive char-by-char search runs only once per distinct expression.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn retrieval_cache_avoids_refetching_same_scalar() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(BooleanResponder)
        .mount(&server)
        .await;

    let ctx = make_ctx(&server.uri(), vec![Technique::BooleanBlind]);
    let retriever = rsmap_core::extract::establish(&ctx, None)
        .await
        .unwrap()
        .expect("a boolean channel should establish");

    let first = retriever.retrieve_string("DATABASE()").await.unwrap();
    assert_eq!(first.as_deref(), Some(CURRENT_DB));
    let after_first = server.received_requests().await.unwrap().len();

    // Second identical read must hit the cache: zero new HTTP requests.
    let second = retriever.retrieve_string("DATABASE()").await.unwrap();
    assert_eq!(second, first);
    let after_second = server.received_requests().await.unwrap().len();
    assert_eq!(
        after_first, after_second,
        "a cached re-read must send no further requests"
    );
    assert!(
        after_first > 0,
        "the first read must actually hit the server"
    );
}
