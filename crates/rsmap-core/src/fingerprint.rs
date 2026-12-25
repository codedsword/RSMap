//! DBMS fingerprinting.
//!
//! Passive: scan response bodies for known error signatures. Active: once a
//! boolean-capable injection point and boundary are known, run each
//! back-end's own true/false probes (see [`Dialect::fingerprint_probes`])
//! and confirm via the same page-comparison logic used by boolean
//! detection. This matters beyond labeling: extraction falls back to MySQL's
//! dialect when the DBMS can't be identified, so a target that goes
//! unrecognized here gets MySQL-shaped SQL (backtick identifiers, etc.)
//! against a real non-MySQL server — silently wrong results, not an error.

use crate::detect::{Baseline, DetectCtx};
use crate::model::Parameter;
use crate::techniques::evaluate_pair;
use anyhow::Result;
use rsmap_payloads::{dialect::Dialect, errors::match_error, Boundary, Dbms};

/// Every back-end with its own active probes, most-common-first.
const CANDIDATES: &[Dbms] = &[
    Dbms::MySql,
    Dbms::PostgreSql,
    Dbms::MsSql,
    Dbms::Oracle,
    Dbms::Sqlite,
];

/// Best-effort DBMS detection for a confirmed injection point.
pub async fn detect_dbms(
    ctx: &DetectCtx,
    param: &Parameter,
    boundary: &Boundary,
    baseline: &Baseline,
) -> Result<Option<Dbms>> {
    // A user-forced DBMS wins.
    if let Some(d) = ctx.forced_dbms {
        return Ok(Some(d));
    }

    // Passive: did the baseline already name a backend?
    if let Some(d) = match_error(&baseline.response.body) {
        return Ok(Some(d));
    }

    // Active: each candidate's own boolean probes, framed by the known
    // boundary. Each pair is engineered to diverge *only* on its back-end
    // (see `fingerprint_probes`'s doc comment) — every other engine errors
    // identically on both variants, so no divergence there.
    for &candidate in CANDIDATES {
        for (true_cond, false_cond) in Dialect::for_dbms(candidate).fingerprint_probes() {
            let tv = ctx.inject(param, boundary, true_cond);
            let fv = ctx.inject(param, boundary, false_cond);
            let tr = ctx.request(param, &tv).await?;
            let fr = ctx.request(param, &fv).await?;

            // Opportunistic passive hit on either probe response.
            if let Some(d) = match_error(&tr.body).or_else(|| match_error(&fr.body)) {
                return Ok(Some(d));
            }

            if evaluate_pair(ctx, baseline, &tr, &fr).is_some() {
                return Ok(Some(candidate));
            }
        }
    }

    Ok(None)
}
