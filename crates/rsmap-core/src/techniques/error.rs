//! Error-based detection: force a DBMS error and both detect the injection and
//! fingerprint the backend from the error text.

use crate::detect::{Baseline, DetectCtx};
use crate::model::{InjectionPoint, Parameter};
use anyhow::Result;
use rsmap_payloads::{default_boundaries, errors::match_error, mysql, Technique};

pub async fn probe(
    ctx: &DetectCtx,
    param: &Parameter,
    baseline: &Baseline,
) -> Result<Option<InjectionPoint>> {
    let baseline_error = match_error(&baseline.response.body);

    // 1) Raw syntax-breakers appended directly to the value. A resulting DBMS
    //    error that was not already on the baseline proves injection.
    let raw_triggers = ["'", "\"", "')", "';", "\\"];
    for trigger in raw_triggers {
        let value = format!("{}{}", param.value, trigger);
        let resp = ctx.request(param, &value).await?;
        if let Some(dbms) = new_error(&resp.body, baseline_error) {
            return Ok(Some(found(
                param,
                trigger.to_string(),
                "syntax error",
                dbms,
                0.85,
            )));
        }
    }

    // 2) Structured error-based payloads (extractvalue/updatexml/double-query),
    //    framed by each boundary. These are stronger and MySQL-specific.
    for boundary in default_boundaries() {
        for payload in mysql::error_payloads(mysql::version_expr()) {
            let value = ctx.inject(param, boundary, &payload);
            let resp = ctx.request(param, &value).await?;
            if let Some(dbms) = new_error(&resp.body, baseline_error) {
                let full = format!("{}{}{}", boundary.prefix, payload, boundary.suffix);
                return Ok(Some(found(param, full, boundary.label, dbms, 0.92)));
            }
        }
    }

    Ok(None)
}

/// Return the DBMS of an error in `body` only if it differs from a baseline
/// error that was already present (avoids flagging always-erroring pages).
fn new_error(
    body: &str,
    baseline_error: Option<rsmap_payloads::Dbms>,
) -> Option<rsmap_payloads::Dbms> {
    let found = match_error(body)?;
    match baseline_error {
        Some(b) if b == found => None,
        _ => Some(found),
    }
}

fn found(
    param: &Parameter,
    payload: String,
    boundary: impl Into<String>,
    dbms: rsmap_payloads::Dbms,
    confidence: f64,
) -> InjectionPoint {
    InjectionPoint {
        place: param.place,
        parameter: param.name.clone(),
        technique: Technique::Error,
        dbms: Some(dbms),
        payload,
        boundary: boundary.into(),
        confidence,
        note: format!("DBMS error surfaced ({dbms})"),
    }
}
