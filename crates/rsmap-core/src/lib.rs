//! RSMap detection engine.
//!
//! This library is the reusable core: it parses a target, drives the request
//! engine, runs the four v0.1 detection techniques (boolean-blind, error,
//! UNION, time-blind), and fingerprints the backend. The CLI is a thin shell
//! over [`run_detection`].

pub mod detect;
pub mod fingerprint;
pub mod model;
pub mod parse;
pub mod techniques;

pub use detect::{DetectCtx, MatchOpts};
pub use model::{Dbms, DetectionReport, InjectionPoint, Parameter, Place, Target, Technique};
pub use parse::{target_from_args, target_from_request_file, TargetArgs};

use anyhow::Result;

/// Convenience entry point: run detection with an already-built context.
pub async fn run_detection(ctx: &DetectCtx) -> Result<DetectionReport> {
    detect::run(ctx).await
}

/// The default technique set (boolean, error, UNION, time) in sqlmap order.
pub fn default_techniques() -> Vec<Technique> {
    vec![
        Technique::BooleanBlind,
        Technique::Error,
        Technique::Union,
        Technique::TimeBlind,
    ]
}

/// Parse sqlmap's `--technique` letter set (e.g. "BEUT") into techniques.
pub fn techniques_from_letters(s: &str) -> Vec<Technique> {
    s.chars().filter_map(Technique::from_letter).collect()
}
