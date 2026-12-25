//! RSMap CLI entry point.

mod args;
mod report;

use anyhow::{Context, Result};
use args::Args;
use clap::Parser;
use rsmap_core::{
    detect::{DetectCtx, MatchOpts},
    parse::{target_from_args, target_from_request_file, TargetArgs},
    techniques_from_letters, Dbms, EnumRequest, Target,
};
use rsmap_http::{Engine, EngineConfig};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_tracing(args.verbose);

    print_banner();

    // Warn about reserved flags that this version doesn't implement yet.
    let pending = args.unimplemented_requested();
    if !pending.is_empty() {
        eprintln!("[!] {} not implemented yet; ignoring.", pending.join(", "));
    }

    let target = build_target(&args)?;
    if target.params.is_empty() {
        eprintln!("[-] no testable parameters found. Provide some via the URL query, --data, or --cookie.");
        std::process::exit(2);
    }

    let ctx = build_context(&args, target)?;
    let report = rsmap_core::run_detection(&ctx).await?;
    report::print_report(&report, args.output_format);

    // Enumeration/extraction (v0.2): only meaningful if a point was confirmed.
    if args.wants_enumeration() || args.sql_shell {
        if report.is_vulnerable() {
            // Reuse the most-confident point detection found, so extraction
            // re-confirms it instead of rescanning every parameter.
            let hint = report.points.first();
            if (args.columns || args.dump) && args.table.is_none() {
                eprintln!("[!] --columns/--dump need a table (-T); skipping them.");
            }
            if args.wants_enumeration() {
                let req = build_enum_request(&args);
                let enum_report = rsmap_core::run_enumeration(&ctx, &req, hint).await?;
                report::print_enum_report(&enum_report, args.output_format);
            }
            if args.sql_shell {
                run_sql_shell(&ctx, hint).await?;
            }
        } else {
            eprintln!("[-] enumeration requested but no injection point was confirmed.");
        }
    }

    // Exit code: 0 vulnerable, 1 clean (handy for scripts/CI).
    std::process::exit(if report.is_vulnerable() { 0 } else { 1 });
}

/// Interactive SQL shell: prompt for a query, retrieve its scalar result, repeat
/// until EOF or `exit`/`quit`.
async fn run_sql_shell(ctx: &DetectCtx, hint: Option<&rsmap_core::InjectionPoint>) -> Result<()> {
    use std::io::{BufRead, Write};

    eprintln!("[*] SQL shell — enter a SELECT per line; 'exit' or Ctrl-D to quit.");
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let queries = std::iter::from_fn(|| {
        print!("sql-shell> ");
        let _ = std::io::stdout().flush();
        match lines.next() {
            Some(Ok(line)) => Some(line),
            _ => {
                println!();
                None
            }
        }
    });

    let info = rsmap_core::enumerate::sql_shell(ctx, hint, queries, |q, v| {
        println!("    {q}\n      => {}", v.unwrap_or("NULL"));
    })
    .await?;

    if info.is_none() {
        eprintln!("[-] could not establish a data-retrieval channel for the SQL shell.");
    }
    Ok(())
}

fn build_enum_request(args: &Args) -> EnumRequest {
    EnumRequest {
        banner: args.banner,
        current_user: args.current_user,
        current_db: args.current_db,
        users: args.users,
        dbs: args.dbs,
        tables: args.tables,
        columns: args.columns,
        dump: args.dump,
        db: args.db.clone(),
        table: args.table.clone(),
        cols: args
            .cols
            .as_ref()
            .map(|s| s.split(',').map(|c| c.trim().to_string()).collect()),
        sql_query: args.sql_query.clone(),
    }
}

fn build_target(args: &Args) -> Result<Target> {
    if let Some(path) = &args.request_file {
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("reading request file {path}"))?;
        let mut target = target_from_request_file(&contents, args.force_ssl)?;
        apply_param_filter(&mut target, args);
        return Ok(target);
    }

    let targs = TargetArgs {
        url: args.url.clone(),
        data: args.data.clone(),
        cookie: args.cookie.clone(),
        method: args.method.clone(),
        headers: args.header.clone(),
    };
    let mut target = target_from_args(&targs)?;
    apply_param_filter(&mut target, args);
    Ok(target)
}

/// Restrict tested parameters to those named in `-p`, if given.
fn apply_param_filter(target: &mut Target, args: &Args) {
    if let Some(list) = &args.param {
        let wanted: Vec<&str> = list.split(',').map(|s| s.trim()).collect();
        target
            .params
            .retain(|p| wanted.iter().any(|w| *w == p.name));
    }
}

fn build_context(args: &Args, target: Target) -> Result<DetectCtx> {
    let mut techniques = techniques_from_letters(&args.technique);
    if techniques.is_empty() {
        techniques = rsmap_core::default_techniques();
    }

    let forced_dbms = match &args.dbms {
        Some(s) => Some(Dbms::parse(s).with_context(|| format!("unknown --dbms value: {s}"))?),
        None => None,
    };

    let regexp = match &args.regexp {
        Some(s) => Some(regex::Regex::new(s).with_context(|| format!("invalid --regexp: {s}"))?),
        None => None,
    };
    let match_opts = MatchOpts {
        string: args.string.clone(),
        not_string: args.not_string.clone(),
        regexp,
    };

    let cfg = EngineConfig {
        concurrency: args.threads.max(1),
        timeout: Duration::from_secs(args.timeout),
        retries: args.retries,
        delay: Duration::from_secs(args.delay),
        follow_redirects: true,
        user_agent: args
            .user_agent
            .clone()
            .unwrap_or_else(|| "RSMap/0.2".to_string()),
        proxy: args.proxy.clone(),
    };
    let engine = Engine::new(cfg)?;

    Ok(DetectCtx {
        engine,
        target,
        techniques,
        forced_dbms,
        level: args.level,
        risk: args.risk,
        time_sec: args.time_sec,
        match_opts,
        union_cols_max: args.union_cols.max(1),
    })
}

fn init_tracing(verbose: u8) {
    let level = match verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| format!("rsmap={level}"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn print_banner() {
    eprintln!(
        "RSMap {} — Rust SQL injection detection (authorized testing only)",
        env!("CARGO_PKG_VERSION")
    );
}
