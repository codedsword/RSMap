//! DBMS fingerprinting.
//!
//! Passive: scan response bodies for known error signatures. Active: once a
//! boolean-capable injection point and boundary are known, run DBMS-specific
//! true/false probes and confirm via the same page-comparison logic used by
//! boolean detection. v0.1 ships active probes for MySQL/MariaDB; other
//! backends are still recognized passively via [`errors`].

use crate::detect::{Baseline, DetectCtx};
use crate::model::Parameter;
use crate::techniques::evaluate_pair;
use anyhow::Result;
use rsmap_payloads::{errors::match_error, mysql, Boundary, Dbms};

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

    // Active: MySQL-specific boolean probes framed by the known boundary.
    for (true_cond, false_cond) in mysql::fingerprint_probes() {
        let tv = ctx.inject(param, boundary, true_cond);
        let fv = ctx.inject(param, boundary, false_cond);
        let tr = ctx.request(param, &tv).await?;
        let fr = ctx.request(param, &fv).await?;

        // Opportunistic passive hit on either probe response.
        if let Some(d) = match_error(&tr.body).or_else(|| match_error(&fr.body)) {
            return Ok(Some(d));
        }

        if evaluate_pair(ctx, baseline, &tr, &fr).is_some() {
            return Ok(Some(Dbms::MySql));
        }
    }

    Ok(None)
}
