//! Detection context, baseline capture, trueness logic, and the orchestrator
//! that runs the selected techniques against every eligible parameter.

use crate::model::{Parameter, Place, Target, Technique};
use crate::techniques;
use anyhow::Result;
use regex::Regex;
use rsmap_http::{Engine, PageSignature, Response};
use rsmap_payloads::{boundaries_for, tamper::Tamper, Boundary, Dbms};

/// Page-match overrides from the CLI (`--string`, `--not-string`, `--regexp`).
/// When any is set, "trueness" is decided by these instead of the ratio.
#[derive(Debug, Default, Clone)]
pub struct MatchOpts {
    pub string: Option<String>,
    pub not_string: Option<String>,
    pub regexp: Option<Regex>,
}

impl MatchOpts {
    pub fn is_active(&self) -> bool {
        self.string.is_some() || self.not_string.is_some() || self.regexp.is_some()
    }

    /// Decide whether a response counts as a "true" page under the overrides.
    pub fn page_is_true(&self, resp: &Response) -> bool {
        if let Some(s) = &self.string {
            if !resp.body.contains(s) {
                return false;
            }
        }
        if let Some(s) = &self.not_string {
            if resp.body.contains(s) {
                return false;
            }
        }
        if let Some(re) = &self.regexp {
            if !re.is_match(&resp.body) {
                return false;
            }
        }
        true
    }
}

/// Everything a technique needs to probe a parameter.
pub struct DetectCtx {
    pub engine: Engine,
    pub target: Target,
    pub techniques: Vec<Technique>,
    pub forced_dbms: Option<Dbms>,
    pub level: u8,
    pub risk: u8,
    /// Seconds for the time-based delay payload.
    pub time_sec: u32,
    pub match_opts: MatchOpts,
    /// Upper bound for UNION column-count search.
    pub union_cols_max: usize,
    /// Tamper chain applied to every payload for WAF/IDS evasion (`--tamper`).
    pub tamper: Vec<Tamper>,
}

impl DetectCtx {
    /// Compose an injected value: original + boundary.prefix + payload + suffix.
    /// The payload (but not the boundary framing) is run through the tamper
    /// chain first, so evasion transforms touch only the SQL body.
    pub fn inject(&self, param: &Parameter, b: &Boundary, payload: &str) -> String {
        let payload = rsmap_payloads::tamper::apply(&self.tamper, payload);
        format!("{}{}{}{}", param.value, b.prefix, payload, b.suffix)
    }

    /// Injection boundaries in scope for the configured `--level`.
    pub fn boundaries(&self) -> Vec<&'static Boundary> {
        boundaries_for(self.level)
    }

    /// Send a request where `param` carries `value`.
    pub async fn request(&self, param: &Parameter, value: &str) -> Result<Response> {
        let req = self.target.build_request(param, value);
        Ok(self.engine.send(&req).await?)
    }
}

/// The unmodified response and its signature, captured once per run.
pub struct Baseline {
    pub response: Response,
    pub signature: PageSignature,
}

impl Baseline {
    pub async fn capture(ctx: &DetectCtx) -> Result<Baseline> {
        let req = ctx.target.baseline_request();
        let response = ctx.engine.send(&req).await?;
        let signature = PageSignature::from_response(&response);
        Ok(Baseline {
            response,
            signature,
        })
    }
}

/// Is a parameter in scope for the configured `--level`?
///
/// Level 1: GET/POST. Level 2: + Cookie. Level 3+: + Header.
pub(crate) fn place_in_scope(place: Place, level: u8) -> bool {
    match place {
        Place::Get | Place::Post | Place::Json | Place::UriInline => true,
        Place::Cookie => level >= 2,
        Place::Header => level >= 3,
    }
}

/// Run detection over every eligible parameter and technique.
pub async fn run(ctx: &DetectCtx) -> Result<crate::model::DetectionReport> {
    let baseline = Baseline::capture(ctx).await?;
    let mut points = Vec::new();

    let params: Vec<Parameter> = ctx
        .target
        .params
        .iter()
        .filter(|p| place_in_scope(p.place, ctx.level))
        .cloned()
        .collect();

    for param in &params {
        for technique in &ctx.techniques {
            let found = match technique {
                Technique::BooleanBlind => {
                    techniques::boolean_blind::probe(ctx, param, &baseline).await?
                }
                Technique::Error => techniques::error::probe(ctx, param, &baseline).await?,
                Technique::Union => techniques::union::probe(ctx, param, &baseline).await?,
                Technique::TimeBlind => {
                    techniques::time_blind::probe(ctx, param, &baseline).await?
                }
                // Stacked queries are reserved for a later phase.
                Technique::StackedQuery => None,
            };
            if let Some(mut ip) = found {
                // Honor a user-forced DBMS.
                if let Some(d) = ctx.forced_dbms {
                    ip.dbms = Some(d);
                }
                points.push(ip);
            }
        }
    }

    // Rank most-confident first; stable so technique order breaks ties.
    points.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    Ok(crate::model::DetectionReport {
        url: ctx.target.base_url.to_string(),
        points,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_gates_places() {
        assert!(place_in_scope(Place::Get, 1));
        assert!(!place_in_scope(Place::Cookie, 1));
        assert!(place_in_scope(Place::Cookie, 2));
        assert!(!place_in_scope(Place::Header, 2));
        assert!(place_in_scope(Place::Header, 3));
    }
}
