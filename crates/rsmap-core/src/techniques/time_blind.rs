//! Time-based blind detection: inject a conditional delay and confirm the
//! response time tracks it. A reproducible delay is a strong, content-agnostic
//! signal. In v0.1 the delay payloads are MySQL `SLEEP`, so a hit also
//! fingerprints the backend as MySQL.

use crate::detect::{Baseline, DetectCtx};
use crate::model::{InjectionPoint, Parameter};
use anyhow::Result;
use rsmap_payloads::{default_boundaries, mysql, Dbms, Technique};

/// Fraction of the requested delay the response must exceed to count as a hit.
const DELAY_FACTOR: f64 = 0.9;

pub async fn probe(
    ctx: &DetectCtx,
    param: &Parameter,
    baseline: &Baseline,
) -> Result<Option<InjectionPoint>> {
    let delay = ctx.time_sec.max(1) as f64;
    let threshold = delay * DELAY_FACTOR;
    let baseline_rtt = baseline.response.elapsed.as_secs_f64();

    // If the site is already slower than our threshold, time-based is unsafe.
    if baseline_rtt >= threshold {
        return Ok(None);
    }

    for boundary in default_boundaries() {
        for payload in mysql::time_delay_payloads(ctx.time_sec) {
            // `OR SLEEP(...)` can delay on every row; gate behind --risk >= 2.
            if payload.contains("OR SLEEP") && ctx.risk < 2 {
                continue;
            }

            let value = ctx.inject(param, boundary, &payload);
            let first = ctx.request(param, &value).await?;
            if first.elapsed.as_secs_f64() < threshold {
                continue;
            }

            // Confirm it is reproducible and not a one-off network blip.
            let second = ctx.request(param, &value).await?;
            if second.elapsed.as_secs_f64() < threshold {
                continue;
            }

            return Ok(Some(InjectionPoint {
                place: param.place,
                parameter: param.name.clone(),
                technique: Technique::TimeBlind,
                // SLEEP() confirms MySQL/MariaDB.
                dbms: Some(Dbms::MySql),
                payload: format!("{}{}{}", boundary.prefix, payload, boundary.suffix),
                boundary: boundary.label.to_string(),
                confidence: 0.9,
                note: format!(
                    "response delayed ~{:.1}s for a {}s payload (baseline ~{:.2}s)",
                    second.elapsed.as_secs_f64(),
                    ctx.time_sec,
                    baseline_rtt
                ),
            }));
        }
    }
    Ok(None)
}
