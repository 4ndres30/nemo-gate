#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stub de la librería de kernels `nex0`.
//! Preparada para Fase 3: backend de cómputo configurable mediante
//! las features `cpu-avx2` (defecto) y `gpu`.

/// Backend de cómputo disponible para los kernels nex0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComputeBackend {
    #[default]
    CpuAvx2,
    GpuCuda,
}

/// Contexto de ejecución de un kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelContext {
    pub backend: ComputeBackend,
}

/// Módulo de kernels SIMD (AVX2 con respaldo escalar).
pub mod simd;

pub use simd::{
    byte_offset_to_line_col, count_newlines, find_substring_all,
    GPU_MIN_BYTES, GPU_MIN_PATTERNS, should_use_gpu,
};

/// Comprueba que el módulo de kernels está listo para construir (Fase 1 stub).
pub fn kernel_ready() -> &'static str {
    "nex0-kernels: phase-1 stub ready (backend: CpuAvx2)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_backend_is_cpu_avx2() {
        assert_eq!(KernelContext::default().backend, ComputeBackend::CpuAvx2);
    }

    #[test]
    fn kernel_ready_returns_non_empty_message() {
        let message = kernel_ready();
        assert!(!message.is_empty());
        assert!(message.contains("CpuAvx2"));
    }
}
