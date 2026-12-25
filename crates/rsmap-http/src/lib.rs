//! The RSMap request engine: a thin async wrapper over `reqwest` that captures
//! timing, bounds concurrency, and normalizes responses into comparable
//! signatures for boolean-based detection.

pub mod client;
pub mod signature;

pub use client::{scrape_token, Auth, Engine, EngineConfig, HttpError, Method, Request, Response};
pub use signature::PageSignature;
