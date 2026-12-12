#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Libreria de kernels `nex0-kernels` (CPU AVX2+FMA y contrato GPU CUDA sm_75).

/// Backend de cómputo disponible para los kernels nex0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComputeBackend {
    #[default]
    CpuAvx2,
    GpuCuda,
}

impl ComputeBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CpuAvx2 => "cpu_avx2",
            Self::GpuCuda => "gpu_cuda",
        }
    }
}

/// Contexto de ejecución de un kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelContext {
    pub backend: ComputeBackend,
}

/// Módulo de kernels SIMD (AVX2+FMA con respaldo escalar).
pub mod simd;

pub use simd::{
    byte_offset_to_line_col, count_newlines, dot_product_f64, find_substring_all, l2_norm_sq_f64,
    matmul_f64_tiled, should_use_gpu, GPU_MIN_BYTES, GPU_MIN_PATTERNS, VRAM_LIMIT_BYTES,
};

/// Comprueba que el módulo de kernels está listo para construir.
pub fn kernel_ready() -> &'static str {
    "nex0-kernels: avx2+fma ready (backend: CpuAvx2)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_backend_is_cpu_avx2() {
        assert_eq!(KernelContext::default().backend, ComputeBackend::CpuAvx2);
        assert_eq!(ComputeBackend::CpuAvx2.as_str(), "cpu_avx2");
        assert_eq!(ComputeBackend::GpuCuda.as_str(), "gpu_cuda");
    }

    #[test]
    fn kernel_ready_returns_non_empty_message() {
        let message = kernel_ready();
        assert!(!message.is_empty());
        assert!(message.contains("CpuAvx2"));
    }
}
