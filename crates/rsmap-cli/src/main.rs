//! RSMap CLI entry point.

mod args;
mod report;

use anyhow::{Context, Result};
use args::Args;
use clap::Parser;
use rsmap_core::{
    detect::{DetectCtx, MatchOpts},
    parse::{target_from_args, target_from_request_file, TargetArgs},
    techniques_from_letters, Dbms, Target,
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
        eprintln!(
            "[!] {} not implemented in v0.1 (detection core only); ignoring.",
            pending.join(", ")
        );
    }

    let target = build_target(&args)?;
    if target.params.is_empty() {
        eprintln!("[-] no testable parameters found. Provide some via the URL query, --data, or --cookie.");
        std::process::exit(2);
    }

    let ctx = build_context(&args, target)?;
    let report = rsmap_core::run_detection(&ctx).await?;
    report::print_report(&report, args.output_format);

    // Exit code: 0 vulnerable, 1 clean (handy for scripts/CI).
    std::process::exit(if report.is_vulnerable() { 0 } else { 1 });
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
            .unwrap_or_else(|| "RSMap/0.1".to_string()),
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
