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
