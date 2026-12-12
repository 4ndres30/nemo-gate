#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Crate de cómputo core CPU para `nemo-gate` (Fase 2B).
//! Cuatro motores deterministas sin shell: EXACT, BINARY, MATH, SIM.
//! Guardrails obligatorios Gate G2: RAYON2 (2 hilos), RAM 128 MiB, NOSHELL,
//! TIMEOUT cooperativo y PIIGATE.

pub mod binary;
pub mod error;
pub mod exact;
pub mod guardrails;
pub mod math;
pub mod mcp;
pub mod sim;

pub use error::ComputeError;

pub type ComputeResult<T> = Result<T, ComputeError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_result_type_alias_is_result() {
        fn _assert<T>(_r: ComputeResult<T>) {}
        let _: ComputeResult<u64> = Ok(1);
    }
}
