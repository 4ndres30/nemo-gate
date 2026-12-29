#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Núcleo de políticas y tipos del gate `nemo-gate`.

pub mod audit;
pub mod error;
pub mod git_cli;
pub mod index;
pub mod policy;
mod policy_search;
pub mod redact;
pub mod types;

pub use error::GateError;
pub use index::RepoIndex;
pub use types::{
    AuditSnapshot, GateMask, PrNumber, RepoSlug, Sha40, Verdict,
};
