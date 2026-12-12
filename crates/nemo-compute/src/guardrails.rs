#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Guardrails obligatorios de la Fase 2B (Gate G2).
//!
//! - RAYON2: pool dedicado de 2 hilos (LazyLock).
//! - RAM: tope 128 MiB por operación (`nc_ram_128m_reject`).
//! - NOSHELL: enum de operaciones estricto; cero `std::process::Command`.
//! - TIMEOUT: `timeout_ms` (default 5000, max 30000) + `AtomicBool` cooperativo.
//! - PIIGATE: detección y redacción de RUT chileno, emails y tokens `EAA...`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;

use crate::ComputeError;
use serde::{Deserialize, Serialize};

/// Tope estricto de memoria estimada por operación: 128 MiB.
pub const RAM_LIMIT_BYTES: usize = 128 * 1024 * 1024; // 134_217_728

/// Timeout por defecto (ms) y máximo permitido.
pub const TIMEOUT_DEFAULT_MS: u64 = 5000;
pub const TIMEOUT_MAX_MS: u64 = 30000;

/// Pool RAYON2 dedicado: exactamente 2 hilos para no saturar el host
/// (4C/8T) ni afectar PG18/nginx.
///
/// La construcción del pool puede fallar únicamente si el SO no puede crear
/// hilos; es una inicialización de infraestructura única, por lo que se
/// permite `expect` aquí (inicio del proceso, no ruta de usuario).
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

/// Rechaza de inmediato si el costo estimado en bytes excede 128 MiB,
/// **sin alocar** el buffer.
pub fn check_ram(estimated_bytes: usize) -> Result<(), ComputeError> {
    if estimated_bytes > RAM_LIMIT_BYTES {
        return Err(ComputeError::RamLimitExceeded(format!(
            "estimado {estimated_bytes} bytes > 128 MiB ({RAM_LIMIT_BYTES})"
        )));
    }
    Ok(())
}

/// Conjunto estricto de operaciones de cómputo. Cualquier operación fuera de
/// este enum (o intento de comando shell) se rechaza con `UnsupportedOp`.
/// Cero `std::process::Command` en todo el crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeOp {
    Exact,
    Binary,
    Math,
    Sim,
}

/// Valida que `op` sea una operación conocida del enum estricto.
/// Cualquier `op` desconocido devuelve `ComputeError::UnsupportedOp`
/// (`E_COMPUTE_NOSHELL`) sin ejecutar shell.
pub fn validate_op(op: ComputeOp) -> Result<(), ComputeError> {
    // El enum es estricto: solo estas cuatro variantes existen.
    match op {
        ComputeOp::Exact | ComputeOp::Binary | ComputeOp::Math | ComputeOp::Sim => Ok(()),
    }
}

/// Bandera de cancelación cooperativa (AtomicBool) chequeada en bucles.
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
        let ms = timeout_ms.unwrap_or(TIMEOUT_DEFAULT_MS).clamp(1, TIMEOUT_MAX_MS);
        Ok(Self { timeout_ms: ms })
    }
}

/// Detecta patrones de PII (RUT chileno, emails, tokens `EAA...`) en `s`.
/// Nunca se loguean payloads crudos: este helper permite redactar/bloquear
/// antes de registrar en telemetría o logs.
pub fn contains_pii_pattern(s: &str) -> bool {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if bytes[i].is_ascii_digit() && try_chilean_rut(bytes, i) {
            return true;
        }
        if (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'.' | b'_' | b'%' | b'+' | b'-')) && try_email(bytes, i, n) {
            return true;
        }
        if i + 3 <= n && &bytes[i..i + 3] == b"EAA" && try_eaa_token(bytes, i, n) {
            return true;
        }
        i += 1;
    }
    false
}

/// Intenta reconocer un RUT chileno a partir del índice `i`.
fn try_chilean_rut(bytes: &[u8], i: usize) -> bool {
    let n = bytes.len();
    let mut j = i;
    let mut digs = 0usize;
    while j < n && bytes[j].is_ascii_digit() && digs < 2 {
        digs += 1;
        j += 1;
    }
    if digs == 0 {
        return false;
    }
    let mut groups = 0usize;
    while j + 4 <= n && bytes[j] == b'.' && bytes[j + 1..j + 4].iter().all(|b| b.is_ascii_digit()) {
        groups += 1;
        j += 4;
        if groups == 2 {
            break;
        }
    }
    if groups == 1 {
        return false;
    }
    if j + 2 <= n && bytes[j] == b'-' && (bytes[j + 1].is_ascii_digit() || bytes[j + 1] == b'K' || bytes[j + 1] == b'k') {
        return true;
    }
    if groups == 0 && j - i >= 7 && j + 2 <= n && bytes[j] == b'-' && (bytes[j + 1].is_ascii_digit() || bytes[j + 1] == b'K' || bytes[j + 1] == b'k') {
        return true;
    }
    false
}

/// Intenta reconocer un email a partir del índice `i`.
fn try_email(bytes: &[u8], i: usize, n: usize) -> bool {
    let mut j = i;
    while j < n && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'.' | b'_' | b'%' | b'+' | b'-')) {
        j += 1;
    }
    if j == i || j + 3 > n || bytes[j] != b'@' {
        return false;
    }
    j += 1;
    let domain_start = j;
    while j < n && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'.' | b'-')) {
        j += 1;
    }
    if j == domain_start {
        return false;
    }
    // Último punto del dominio: el TLD es lo que sigue a ese punto.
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

/// Intenta reconocer un token EAA... a partir del índice `i`.
fn try_eaa_token(bytes: &[u8], i: usize, n: usize) -> bool {
    let mut j = i + 3;
    while j < n && bytes[j].is_ascii_alphanumeric() {
        j += 1;
    }
    j - i >= 3 + 10 // EAA + al menos 10 alfanuméricos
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
    fn cancel_flag_cooperative() {
        let flag = CancelFlag::new();
        assert!(!flag.is_cancelled());
        assert!(flag.ensure_not_cancelled().is_ok());
        flag.cancel();
        assert!(flag.is_cancelled());
        assert!(matches!(
            match flag.ensure_not_cancelled() {
                Err(e) => e,
                Ok(_) => unreachable!("esperaba E_COMPUTE_TIMEOUT"),
            },
            ComputeError::Timeout(_)
        ));
    }

    #[test]
    fn timeout_config_default_and_clamp() {
        let d = TimeoutConfig::default();
        assert_eq!(d.timeout_ms, TIMEOUT_DEFAULT_MS);
        let c = match TimeoutConfig::new(Some(0)) {
            Ok(c) => c,
            Err(e) => unreachable!("{e:?}"),
        };
        assert_eq!(c.timeout_ms, 1);
        let c = match TimeoutConfig::new(Some(99999)) {
            Ok(c) => c,
            Err(e) => unreachable!("{e:?}"),
        };
        assert_eq!(c.timeout_ms, TIMEOUT_MAX_MS);
        let c = match TimeoutConfig::new(None) {
            Ok(c) => c,
            Err(e) => unreachable!("{e:?}"),
        };
        assert_eq!(c.timeout_ms, TIMEOUT_DEFAULT_MS);
    }

    #[test]
    fn contains_pii_chilean_rut() {
        assert!(contains_pii_pattern("rut 12.345.678-9"));
        assert!(contains_pii_pattern("rut 12345678-K"));
        assert!(contains_pii_pattern("rut 1.234.567-k"));
        assert!(!contains_pii_pattern("numero 12345"));
    }

    #[test]
    fn contains_pii_email() {
        assert!(contains_pii_pattern("contacto: usuario@dominio.cl"));
        assert!(contains_pii_pattern("a.b+c%d@sub.dominio.org"));
        assert!(!contains_pii_pattern("no hay email aqui"));
    }

    #[test]
    fn contains_pii_eaa_token() {
        assert!(contains_pii_pattern("tok EAAabcdefghijklmnopqrstuvwxyz"));
        assert!(contains_pii_pattern("EAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assert!(!contains_pii_pattern("EAA corto"));
    }

    #[test]
    fn validate_op_only_four_variants() {
        assert!(validate_op(ComputeOp::Exact).is_ok());
        assert!(validate_op(ComputeOp::Binary).is_ok());
        assert!(validate_op(ComputeOp::Math).is_ok());
        assert!(validate_op(ComputeOp::Sim).is_ok());
    }
}
