//! Boolean-based blind detection: inject a condition that is always true and
//! one that is always false, and look for a stable page difference.

use crate::detect::{Baseline, DetectCtx};
use crate::fingerprint;
use crate::model::{InjectionPoint, Parameter};
use crate::techniques::evaluate_pair;
use anyhow::Result;
use rsmap_payloads::{default_boundaries, generic::boolean_pairs, Technique};

pub async fn probe(
    ctx: &DetectCtx,
    param: &Parameter,
    baseline: &Baseline,
) -> Result<Option<InjectionPoint>> {
    for boundary in default_boundaries() {
        for pair in boolean_pairs() {
            // `OR` payloads are noisier/riskier; gate behind --risk >= 2.
            if pair.label.starts_with("OR") && ctx.risk < 2 {
                continue;
            }

            let true_val = ctx.inject(param, boundary, pair.true_cond);
            let false_val = ctx.inject(param, boundary, pair.false_cond);
            let true_resp = ctx.request(param, &true_val).await?;
            let false_resp = ctx.request(param, &false_val).await?;

            if let Some(confidence) = evaluate_pair(ctx, baseline, &true_resp, &false_resp) {
                let dbms = fingerprint::detect_dbms(ctx, param, boundary, baseline).await?;
                return Ok(Some(InjectionPoint {
                    place: param.place,
                    parameter: param.name.clone(),
                    technique: Technique::BooleanBlind,
                    dbms,
                    payload: format!("{}{}{}", boundary.prefix, pair.true_cond, boundary.suffix),
                    boundary: boundary.label.to_string(),
                    confidence,
                    note: format!("TRUE/FALSE pages diverge ({})", pair.label),
                }));
            }
        }
    }
    Ok(None)
}
