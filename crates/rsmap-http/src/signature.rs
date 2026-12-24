//! Page signatures for boolean-based comparison.
//!
//! sqlmap decides boolean-blind injectability by comparing the "trueness" of
//! two responses. We capture a compact signature of a page and compute a
//! similarity ratio between signatures. The ratio is a Sørensen–Dice
//! coefficient over whitespace tokens — cheap, order-insensitive to small
//! edits, and bounded in `[0.0, 1.0]`.

use crate::client::Response;
use std::collections::HashMap;

/// A compact, comparable fingerprint of a response body.
#[derive(Debug, Clone)]
pub struct PageSignature {
    pub status: u16,
    pub content_length: usize,
    pub word_count: usize,
    pub line_count: usize,
    /// Token multiset for ratio comparison.
    tokens: HashMap<String, u32>,
    token_total: u32,
}

impl PageSignature {
    /// Build a signature from a response.
    pub fn from_response(resp: &Response) -> Self {
        Self::from_parts(resp.status, &resp.body)
    }

    /// Build a signature from a status and body (used in tests and extraction).
    pub fn from_parts(status: u16, body: &str) -> Self {
        let mut tokens: HashMap<String, u32> = HashMap::new();
        let mut token_total = 0u32;
        for tok in body.split_whitespace() {
            *tokens.entry(tok.to_string()).or_insert(0) += 1;
            token_total += 1;
        }
        PageSignature {
            status,
            content_length: body.len(),
            word_count: body.split_whitespace().count(),
            line_count: body.lines().count(),
            tokens,
            token_total,
        }
    }

    /// Similarity ratio to another signature, in `[0.0, 1.0]`.
    ///
    /// A different HTTP status collapses the ratio to 0.0 — a status flip is a
    /// strong boolean signal on its own. Otherwise the Dice coefficient over
    /// the token multisets is returned.
    pub fn ratio(&self, other: &PageSignature) -> f64 {
        if self.status != other.status {
            return 0.0;
        }
        if self.token_total == 0 && other.token_total == 0 {
            return 1.0;
        }
        let mut intersection = 0u32;
        for (tok, &count) in &self.tokens {
            if let Some(&other_count) = other.tokens.get(tok) {
                intersection += count.min(other_count);
            }
        }
        (2 * intersection) as f64 / (self.token_total + other.token_total) as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_bodies_ratio_one() {
        let a = PageSignature::from_parts(200, "the quick brown fox");
        let b = PageSignature::from_parts(200, "the quick brown fox");
        assert!((a.ratio(&b) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn status_flip_is_zero() {
        let a = PageSignature::from_parts(200, "same body here");
        let b = PageSignature::from_parts(500, "same body here");
        assert_eq!(a.ratio(&b), 0.0);
    }

    #[test]
    fn disjoint_bodies_low_ratio() {
        let a = PageSignature::from_parts(200, "alpha beta gamma delta");
        let b = PageSignature::from_parts(200, "one two three four");
        assert!(a.ratio(&b) < 0.1);
    }

    #[test]
    fn small_edit_high_ratio() {
        let a = PageSignature::from_parts(200, "welcome user you have 3 new messages today");
        let b = PageSignature::from_parts(200, "welcome user you have 4 new messages today");
        let r = a.ratio(&b);
        assert!(r > 0.8, "expected high ratio for one-token edit, got {r}");
    }
}
