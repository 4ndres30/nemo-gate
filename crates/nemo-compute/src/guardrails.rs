#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Guardrails obligatorios de `nemo-compute`:
//! - RAYON2: pool dedicado de 2 hilos (LazyLock) para host LENOVO 80SX 2C/4T.
//! - RAM: tope 128 MiB por operación (`E_COMPUTE_RAM_LIMIT`).
//! - VRAM: tope 3.2 GiB (`VRAM_LIMIT_BYTES`) reservado si existe dGPU (iGPU-only en LENOVO 80SX).
//! - NOSHELL: enum de operaciones estricto; cero `std::process::Command`.
//! - TIMEOUT: `timeout_ms` (default 5000, max 30000) + `AtomicBool` cooperativo.
//! - PIIGATE: detección genérica de correos electrónicos y secretos en logs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;

use crate::ComputeError;
use serde::{Deserialize, Serialize};

/// Tope estricto de memoria estimada por operación: 128 MiB.
pub const RAM_LIMIT_BYTES: usize = 128 * 1024 * 1024;

/// Tope estricto de VRAM para offload GPU (GTX 1650 Mobile 4 GiB -> 3.2 GiB).
pub const VRAM_LIMIT_BYTES: usize = nex0_kernels::VRAM_LIMIT_BYTES;

/// Timeout por defecto (ms) y máximo permitido.
pub const TIMEOUT_DEFAULT_MS: u64 = 5000;
pub const TIMEOUT_MAX_MS: u64 = 30000;

/// Backend efectivo reportado en las salidas de cómputo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackendUsed {
    #[default]
    CpuAvx2,
    GpuCuda,
}

impl From<nex0_kernels::ComputeBackend> for BackendUsed {
    fn from(b: nex0_kernels::ComputeBackend) -> Self {
        match b {
            nex0_kernels::ComputeBackend::CpuAvx2 => Self::CpuAvx2,
            nex0_kernels::ComputeBackend::GpuCuda => Self::GpuCuda,
        }
    }
}

/// Pool RAYON2 dedicado: exactamente 2 hilos para no saturar el host (LENOVO 80SX 2C/4T).
static COMPUTE_POOL: LazyLock<rayon::ThreadPool> = LazyLock::new(|| {
    #[allow(clippy::expect_used)]
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .thread_name(|i| format!("nemo-compute-{i}"))
        .build()
        .expect("rayon pool de 2 hilos debe construirse");
    pool
});

/// Devuelve una referencia al pool RAYON2 dedicado (2 hilos).
pub fn compute_pool() -> &'static rayon::ThreadPool {
    &COMPUTE_POOL
}

/// Rechaza de inmediato si el costo estimado en bytes excede 128 MiB sin alocar.
pub fn check_ram(estimated_bytes: usize) -> Result<(), ComputeError> {
    if estimated_bytes > RAM_LIMIT_BYTES {
        return Err(ComputeError::RamLimitExceeded(format!(
            "estimado {estimated_bytes} bytes > 128 MiB ({RAM_LIMIT_BYTES})"
        )));
    }
    Ok(())
}

/// Conjunto estricto de operaciones de cómputo (NOSHELL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeOp {
    Exact,
    Binary,
    Math,
    Sim,
}

/// Valida que `op` sea una operación permitida del enum estricto.
pub fn validate_op(op: ComputeOp) -> Result<(), ComputeError> {
    match op {
        ComputeOp::Exact | ComputeOp::Binary | ComputeOp::Math | ComputeOp::Sim => Ok(()),
    }
}

/// Bandera de cancelación cooperativa (`AtomicBool`) chequeada en bucles.
#[derive(Debug, Default)]
pub struct CancelFlag {
    inner: AtomicBool,
}

impl CancelFlag {
    pub fn new() -> Self {
        Self {
            inner: AtomicBool::new(false),
        }
    }

    pub fn cancel(&self) {
        self.inner.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.load(Ordering::SeqCst)
    }

    /// Chequea la bandera; si está cancelada, devuelve `Err(Timeout)`.
    pub fn ensure_not_cancelled(&self) -> Result<(), ComputeError> {
        if self.is_cancelled() {
            return Err(ComputeError::Timeout(
                "operación cancelada por timeout/bandera cooperativa".to_string(),
            ));
        }
        Ok(())
    }
}

/// Parámetros de timeout normalizados (default 5000 ms, max 30000 ms).
#[derive(Debug, Clone, Copy)]
pub struct TimeoutConfig {
    pub timeout_ms: u64,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            timeout_ms: TIMEOUT_DEFAULT_MS,
        }
    }
}

impl TimeoutConfig {
    pub fn new(timeout_ms: Option<u64>) -> Result<Self, ComputeError> {
        let ms = timeout_ms
            .unwrap_or(TIMEOUT_DEFAULT_MS)
            .clamp(1, TIMEOUT_MAX_MS);
        Ok(Self { timeout_ms: ms })
    }
}

/// Detecta patrones genéricos de PII (correos electrónicos) en cadenas de telemetría.
pub fn contains_pii_pattern(s: &str) -> bool {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if (bytes[i].is_ascii_alphanumeric()
            || matches!(bytes[i], b'.' | b'_' | b'%' | b'+' | b'-'))
            && try_email(bytes, i, n)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Intenta reconocer un email a partir del índice `i`.
fn try_email(bytes: &[u8], i: usize, n: usize) -> bool {
    let mut j = i;
    while j < n
        && (bytes[j].is_ascii_alphanumeric()
            || matches!(bytes[j], b'.' | b'_' | b'%' | b'+' | b'-'))
    {
        j += 1;
    }
    if j == i || j + 3 > n || bytes[j] != b'@' {
        return false;
    }
    j += 1;
    let domain_start = j;
    while j < n
        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'.' | b'-'))
    {
        j += 1;
    }
    if j == domain_start {
        return false;
    }
    let mut last_dot: Option<usize> = None;
    let mut k = domain_start;
    while k < j {
        if bytes[k] == b'.' {
            last_dot = Some(k);
        }
        k += 1;
    }
    let Some(dot) = last_dot else {
        return false;
    };
    if j - dot < 3 {
        return false;
    }
    let tld = &bytes[dot + 1..j];
    !tld.is_empty() && tld.iter().all(|b| b.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_limit_rejects_over_128mib() {
        assert!(check_ram(RAM_LIMIT_BYTES + 1).is_err());
        assert_eq!(
            match check_ram(RAM_LIMIT_BYTES + 1) {
                Err(e) => e.code(),
                Ok(_) => unreachable!("esperaba E_COMPUTE_RAM_LIMIT"),
            },
            "E_COMPUTE_RAM_LIMIT"
        );
    }

    #[test]
    fn ram_limit_accepts_at_or_under() {
        assert!(check_ram(RAM_LIMIT_BYTES).is_ok());
        assert!(check_ram(0).is_ok());
        assert!(check_ram(1024).is_ok());
    }

    #[test]
    fn compute_pool_has_two_threads() {
        assert_eq!(compute_pool().current_num_threads(), 2);
    }

    #[test]
    fn validate_op_only_four_variants() {
        assert!(validate_op(ComputeOp::Exact).is_ok());
        assert!(validate_op(ComputeOp::Binary).is_ok());
        assert!(validate_op(ComputeOp::Math).is_ok());
        assert!(validate_op(ComputeOp::Sim).is_ok());
    }

    #[test]
    fn cancel_flag_cooperative() {
        let f = CancelFlag::new();
        assert!(!f.is_cancelled());
        assert!(f.ensure_not_cancelled().is_ok());
        f.cancel();
        assert!(f.is_cancelled());
        assert!(f.ensure_not_cancelled().is_err());
    }

    #[test]
    fn timeout_config_default_and_clamp() {
        assert_eq!(TimeoutConfig::default().timeout_ms, TIMEOUT_DEFAULT_MS);
        let max = match TimeoutConfig::new(Some(999_999)) {
            Ok(t) => t.timeout_ms,
            Err(_) => unreachable!("clamp no falla"),
        };
        assert_eq!(max, TIMEOUT_MAX_MS);
        let min = match TimeoutConfig::new(Some(0)) {
            Ok(t) => t.timeout_ms,
            Err(_) => unreachable!("clamp no falla"),
        };
        assert_eq!(min, 1);
    }

    #[test]
    fn contains_pii_email() {
        assert!(contains_pii_pattern("contacto: ops@example.com"));
        assert!(!contains_pii_pattern("sin correos ni patrones"));
    }
}
