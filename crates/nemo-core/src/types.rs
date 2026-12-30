#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::error::GateError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// SHA-40 hexadecimal validado exactamente (40 caracteres [0-9a-f]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha40(String);

impl Sha40 {
    pub fn new(value: impl AsRef<str>) -> Result<Self, GateError> {
        let text = value.as_ref();
        if text.len() != 40 || !text.is_ascii() || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(GateError::PolicyDenied(format!(
                "sha invalido (se requieren 40 hex minusculas): {text}"
            )));
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<Sha40> for String {
    fn from(value: Sha40) -> Self {
        value.0
    }
}

impl TryFrom<String> for Sha40 {
    type Error = GateError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl FromStr for Sha40 {
    type Err = GateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl JsonSchema for Sha40 {
    fn schema_name() -> String {
        "Sha40".to_string()
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        generator.subschema_for::<String>()
    }
}

/// Numero de pull request validado (mayor que cero).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct PrNumber(u64);

impl PrNumber {
    pub fn new(value: u64) -> Result<Self, GateError> {
        if value == 0 {
            return Err(GateError::PolicyDenied(format!(
                "numero de PR invalido (debe ser > 0): {value}"
            )));
        }
        Ok(Self(value))
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<u64> for PrNumber {
    type Error = GateError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PrNumber> for u64 {
    fn from(value: PrNumber) -> Self {
        value.0
    }
}

impl JsonSchema for PrNumber {
    fn schema_name() -> String {
        "PrNumber".to_string()
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        generator.subschema_for::<u64>()
    }
}

/// Slug de repositorio `owner/name` validado.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RepoSlug(String);

impl RepoSlug {
    pub fn new(value: impl AsRef<str>) -> Result<Self, GateError> {
        let text = value.as_ref();
        let parts: Vec<&str> = text.split('/').collect();
        if parts.len() != 2 || parts.iter().any(|p| p.is_empty() || p.contains(' ')) {
            return Err(GateError::PolicyDenied(format!(
                "slug invalido (se requiere owner/name): {text}"
            )));
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn owner(&self) -> &str {
        self.0.split('/').next().unwrap_or("")
    }

    pub fn name(&self) -> &str {
        self.0.split('/').nth(1).unwrap_or("")
    }
}

impl From<RepoSlug> for String {
    fn from(value: RepoSlug) -> Self {
        value.0
    }
}

impl TryFrom<String> for RepoSlug {
    type Error = GateError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl FromStr for RepoSlug {
    type Err = GateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl JsonSchema for RepoSlug {
    fn schema_name() -> String {
        "RepoSlug".to_string()
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        generator.subschema_for::<String>()
    }
}

/// Veredicto de revision de pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Approve,
    RequestChanges,
    Merge,
}

/// Mascara de bits de estado del gate (u8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct GateMask(u8);

impl GateMask {
    pub const APPROVED: u8 = 1 << 0;
    pub const REQUEST_CHANGES: u8 = 1 << 1;
    pub const MERGEABLE: u8 = 1 << 2;
    pub const CI_GREEN: u8 = 1 << 3;
    pub const SCOPE_LOCKED: u8 = 1 << 4;
    pub const POLICY_OK: u8 = 1 << 5;
    pub const HUMAN_GATE_OK: u8 = 1 << 6;
    pub const SHA_VERIFIED: u8 = 1 << 7;

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn all() -> Self {
        Self(0xFF)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    pub const fn from_bits(bits: u8) -> Option<Self> {
        Some(Self(bits))
    }

    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits)
    }
}

/// Instantanea de auditoria ultra-compacta de un repositorio/PR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditSnapshot {
    pub repo: RepoSlug,
    pub head_sha: Sha40,
    pub pr_number: Option<PrNumber>,
    pub gate_mask: GateMask,
    pub verdict: Option<Verdict>,
    pub changed_files: Vec<String>,
    pub total_lines: u64,
    pub human_gate_required: bool,
    pub domain_mix_violation: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn require_ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => unreachable!("operacion fallo: {error:?}"),
        }
    }

    #[test]
    fn sha40_accepts_valid_hex() {
        let sha = require_ok(Sha40::new("a".repeat(40)));
        assert_eq!(sha.as_str().len(), 40);
    }

    #[test]
    fn sha40_rejects_invalid() {
        let err = match Sha40::new("too-short") {
            Err(error) => error,
            Ok(_) => unreachable!("esperaba error de validacion"),
        };
        assert_eq!(err.code(), "E_POLICY_DENIED");
    }

    #[test]
    fn pr_number_rejects_zero() {
        let err = match PrNumber::new(0) {
            Err(error) => error,
            Ok(_) => unreachable!("esperaba error de validacion"),
        };
        assert_eq!(err.code(), "E_POLICY_DENIED");
        assert!(PrNumber::new(1).is_ok());
    }

    #[test]
    fn repo_slug_validates_owner_name() {
        assert!(RepoSlug::new("owner/name").is_ok());
        assert!(RepoSlug::new("owner").is_err());
        assert!(RepoSlug::new("/name").is_err());
        let slug = require_ok(RepoSlug::new("a/b"));
        assert_eq!(slug.owner(), "a");
        assert_eq!(slug.name(), "b");
    }

    #[test]
    fn gate_mask_bit_ops() {
        let mut mask = GateMask::empty();
        assert!(mask.is_empty());
        mask.insert(GateMask::from_bits_truncate(GateMask::POLICY_OK));
        assert!(mask.contains(GateMask::from_bits_truncate(GateMask::POLICY_OK)));
        assert!(!mask.contains(GateMask::from_bits_truncate(GateMask::CI_GREEN)));
        mask.remove(GateMask::from_bits_truncate(GateMask::POLICY_OK));
        assert!(mask.is_empty());
    }

    #[test]
    fn audit_snapshot_serializes_compact() {
        let snapshot = AuditSnapshot {
            repo: require_ok(RepoSlug::new("owner/name")),
            head_sha: require_ok(Sha40::new("a".repeat(40))),
            pr_number: Some(require_ok(PrNumber::new(1))),
            gate_mask: GateMask::from_bits_truncate(GateMask::POLICY_OK),
            verdict: None,
            changed_files: vec!["src/lib.rs".to_string()],
            total_lines: 42,
            human_gate_required: false,
            domain_mix_violation: false,
        };
        let json = require_ok(serde_json::to_string(&snapshot));
        assert!(json.contains("gate_mask"));
        assert_eq!(json.matches("gate_mask").count(), 1);
    }
}
