//! Detection techniques. Each `probe` tests one parameter and returns a
//! confirmed [`InjectionPoint`](crate::model::InjectionPoint) or `None`.
//!
//! The plan calls for a `Technique` trait; in Rust we get the same extensible,
//! testable shape with one `probe` function per module plus the enum dispatch
//! in [`crate::detect::run`], and without boxing async trait objects.

pub mod boolean_blind;
pub mod error;
pub mod time_blind;
pub mod union;

use crate::detect::{Baseline, DetectCtx};
use rsmap_http::{PageSignature, Response};

/// Threshold: a "true" page must look at least this similar to the baseline.
const TRUE_SIMILARITY: f64 = 0.95;
/// Threshold: a "false" page must diverge below this similarity.
const FALSE_SIMILARITY: f64 = 0.80;
/// Minimum gap between true- and false-page similarity to call it injectable.
const MIN_GAP: f64 = 0.15;
/// Threshold for UNION marker reflection: a page echoing an injected marker
/// as real query output should still look structurally like the baseline
/// (same template/surrounding content, just one new row); a DB error page
/// that merely echoes the raw value back inside its error text — observed
/// live against PostgreSQL 16, whose "invalid input syntax for type integer:
/// \"<value>\"" message does exactly this when the marker lands in a
/// type-mismatched column — looks nothing like it. A bare `body.contains()`
/// check can't tell these apart, since the marker is present either way.
/// Looser than `TRUE_SIMILARITY` since a genuinely reflected row adds new
/// content that boolean-blind's true/false pages don't.
const UNION_REFLECTION_SIMILARITY: f64 = 0.5;

/// True when `resp` both contains `marker` and is structurally similar
/// enough to `baseline` to be a genuine reflected column, not the value
/// merely echoed back inside an unrelated DB error page.
pub(crate) fn marker_reflected(resp: &Response, marker: &str, baseline: &Baseline) -> bool {
    resp.body.contains(marker)
        && PageSignature::from_response(resp).ratio(&baseline.signature)
            >= UNION_REFLECTION_SIMILARITY
}

/// Evaluate a TRUE/FALSE response pair. Returns a confidence in `(0,1]` when
/// the pair indicates a genuine boolean difference, else `None`.
///
/// With `--string`/`--not-string`/`--regexp` active, trueness is decided by
/// those overrides. Otherwise it is decided by page-signature similarity to
/// the baseline.
pub(crate) fn evaluate_pair(
    ctx: &DetectCtx,
    baseline: &Baseline,
    true_resp: &Response,
    false_resp: &Response,
) -> Option<f64> {
    if ctx.match_opts.is_active() {
        let t = ctx.match_opts.page_is_true(true_resp);
        let f = ctx.match_opts.page_is_true(false_resp);
        return if t && !f { Some(0.95) } else { None };
    }

    let ts = PageSignature::from_response(true_resp);
    let fs = PageSignature::from_response(false_resp);
    let base_true = baseline.signature.ratio(&ts);
    let base_false = baseline.signature.ratio(&fs);
    let gap = base_true - base_false;

    if base_true >= TRUE_SIMILARITY && base_false <= FALSE_SIMILARITY && gap >= MIN_GAP {
        // Confidence scales with how cleanly the pages separate.
        Some((0.5 + gap / 2.0).min(0.99))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn page(body: &str) -> Response {
        Response {
            status: 200,
            body: body.to_string(),
            elapsed: Duration::ZERO,
        }
    }

    fn baseline(body: &str) -> Baseline {
        let response = page(body);
        let signature = PageSignature::from_response(&response);
        Baseline {
            response,
            signature,
        }
    }

    const APP: &str = "<html><body>Welcome back, valued user. Your dashboard \
        has twelve new notifications and a long list of recent activity \
        entries spanning many lines of ordinary page content.</body></html>";

    #[test]
    fn marker_reflected_accepts_a_real_reflected_row() {
        let base = baseline(APP);
        // A genuine reflection: the marker lands inside the normal template.
        let resp = page(&format!("{APP} extra-row: rSmAp12345678"));
        assert!(marker_reflected(&resp, "rSmAp12345678", &base));
    }

    #[test]
    fn marker_reflected_rejects_the_marker_echoed_inside_a_db_error() {
        // Found live against PostgreSQL 16: a type-mismatched literal is
        // echoed verbatim in the error text, so a bare `contains()` check
        // would wrongly call this a reflection.
        let base = baseline(APP);
        let resp = page("Database error: invalid input syntax for type integer: \"rSmAp12345678\"");
        assert!(
            resp.body.contains("rSmAp12345678"),
            "sanity: marker present"
        );
        assert!(!marker_reflected(&resp, "rSmAp12345678", &base));
    }
}
