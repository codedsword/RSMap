//! UNION-query detection: discover the column count, then inject a
//! `UNION ALL SELECT` that reflects a unique marker into the page.

use crate::detect::{Baseline, DetectCtx};
use crate::fingerprint;
use crate::model::{InjectionPoint, Parameter};
use crate::techniques::marker_reflected;
use anyhow::Result;
use rsmap_payloads::{default_boundaries, generic::union_nulls, Technique};

/// Generate a random marker unlikely to occur naturally in a page.
fn marker() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let n: u32 = rng.gen();
    format!("rSmAp{n:08x}")
}

pub async fn probe(
    ctx: &DetectCtx,
    param: &Parameter,
    baseline: &Baseline,
) -> Result<Option<InjectionPoint>> {
    for boundary in default_boundaries() {
        for cols in 1..=ctx.union_cols_max {
            // Place the marker in each column position in turn.
            for pos in 0..cols {
                let mk = marker();
                let payload = union_nulls(cols, Some(pos), &mk);
                let value = ctx.inject(param, boundary, &payload);
                let resp = ctx.request(param, &value).await?;

                // The marker must appear in the injected page but not the
                // baseline (guards against it being echoed unconditionally),
                // and the page must still look like a real result (not the
                // value merely echoed inside a DB error — see
                // `marker_reflected`'s doc comment).
                if marker_reflected(&resp, &mk, baseline) && !baseline.response.body.contains(&mk) {
                    let dbms = fingerprint::detect_dbms(ctx, param, boundary, baseline).await?;
                    return Ok(Some(InjectionPoint {
                        place: param.place,
                        parameter: param.name.clone(),
                        technique: Technique::Union,
                        dbms,
                        payload: format!(
                            "{}{}{}",
                            boundary.prefix,
                            union_nulls(cols, Some(pos), "<marker>"),
                            boundary.suffix
                        ),
                        boundary: boundary.label.to_string(),
                        confidence: 0.95,
                        note: format!(
                            "{cols}-column UNION, marker reflected in column {}",
                            pos + 1
                        ),
                    }));
                }
            }
        }
    }
    Ok(None)
}
