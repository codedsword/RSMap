//! RSMap detection engine.
//!
//! This library is the reusable core: it parses a target, drives the request
//! engine, runs the four v0.1 detection techniques (boolean-blind, error,
//! UNION, time-blind), and fingerprints the backend. The CLI is a thin shell
//! over [`run_detection`].

pub mod detect;
pub mod enumerate;
pub mod extract;
pub mod fingerprint;
pub mod model;
pub mod parse;
pub mod techniques;

pub use detect::{DetectCtx, MatchOpts};
pub use enumerate::EnumRequest;
pub use model::{
    Dbms, DetectionReport, DumpTable, EnumReport, InjectionPoint, Parameter, Place, TableColumns,
    Target, Technique,
};
pub use parse::{target_from_args, target_from_request_file, TargetArgs};
pub use rsmap_payloads::tamper::{self, Tamper};

use anyhow::Result;

/// Convenience entry point: run detection with an already-built context.
pub async fn run_detection(ctx: &DetectCtx) -> Result<DetectionReport> {
    detect::run(ctx).await
}

/// Convenience entry point: run enumeration/extraction (v0.2). `hint` is the
/// injection point detection confirmed, so extraction need not rescan.
pub async fn run_enumeration(
    ctx: &DetectCtx,
    req: &EnumRequest,
    hint: Option<&InjectionPoint>,
) -> Result<EnumReport> {
    enumerate::run(ctx, req, hint).await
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
