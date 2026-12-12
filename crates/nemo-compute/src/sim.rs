#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Motor SIM: simulador Monte Carlo determinista paralelo (PRNG basado en contador
//! `SplitMix64(seed, idx)` sobre RAYON2), con distribuciones triangular exacta y
//! normal Box-Muller, devolviendo `p10`, `p50`, `p90`, `mean`, `elapsed_ms` y
//! `backend_used`.

use crate::guardrails::{check_ram, compute_pool, validate_op, BackendUsed, CancelFlag, ComputeOp};
use crate::{ComputeError, ComputeResult};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::time::Instant;

/// Restricción de dominio sobre las muestras.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SimBounds {
    #[default]
    Unbounded,
    NonNegative,
}

/// Distribución de muestreo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SimDistribution {
    #[default]
    Triangular,
    Normal,
}

/// Entrada del motor SIM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimInput {
    pub seed: u64,
    pub iterations: u64,
    #[serde(default)]
    pub bounds: SimBounds,
    pub distribution: SimDistribution,
    /// Parámetros triangular: [min, mode, max].
    #[serde(default)]
    pub triangular: [f64; 3],
    /// Parámetros normal: [mean, std_dev].
    #[serde(default)]
    pub normal: [f64; 2],
}

/// Salida del motor SIM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimOutput {
    pub p10: f64,
    pub p50: f64,
    pub p90: f64,
    pub mean: f64,
    pub elapsed_ms: u128,
    pub iterations_completed: u64,
    pub backend_used: BackendUsed,
}

fn validate_sim_params(input: &SimInput) -> ComputeResult<()> {
    match input.distribution {
        SimDistribution::Triangular => {
            let [min, mode, max] = input.triangular;
            if !min.is_finite() || !mode.is_finite() || !max.is_finite() {
                return Err(ComputeError::Invalid(
                    "triangular requiere parámetros finitos (sin NaN/Inf)".to_string(),
                ));
            }
            if min > mode || mode > max {
                return Err(ComputeError::Invalid(
                    "triangular requiere min <= mode <= max".to_string(),
                ));
            }
        }
        SimDistribution::Normal => {
            let [mean, std_dev] = input.normal;
            if !mean.is_finite() || !std_dev.is_finite() {
                return Err(ComputeError::Invalid(
                    "normal requiere parámetros finitos (sin NaN/Inf)".to_string(),
                ));
            }
            if std_dev < 0.0 {
                return Err(ComputeError::Invalid(
                    "normal requiere std_dev >= 0.0".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Función hash determinista SplitMix64 basada en contador `(seed, idx, stream)`.
/// Garantiza resultados bit-a-bit idénticos independientemente del scheduling paralelo.
#[inline]
fn splitmix64_counter(seed: u64, idx: u64, stream: u64) -> u64 {
    let mut z = seed
        .wrapping_add(idx.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add(stream.wrapping_mul(0xBF58_476D_1CE4_E5B9));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Uniforme determinista en `[0, 1)` a partir del contador `(seed, idx, stream)`.
#[inline]
fn uniform_f64(seed: u64, idx: u64, stream: u64) -> f64 {
    // 53 bits de mantisa IEEE-754.
    let bits = splitmix64_counter(seed, idx, stream) >> 11;
    (bits as f64) * (1.0 / ((1u64 << 53) as f64))
}

/// Muestra de distribución triangular (CDF inversa exacta).
#[inline]
fn sample_triangular(u: f64, params: [f64; 3]) -> f64 {
    let [min, mode, max] = params;
    if max <= min {
        return min;
    }
    let clamped_mode = mode.clamp(min, max);
    let c = (clamped_mode - min) / (max - min);
    if u < c {
        min + (u * (max - min) * (clamped_mode - min)).sqrt()
    } else {
        max - ((1.0 - u) * (max - min) * (max - clamped_mode)).sqrt()
    }
}

/// Muestra de distribución normal Box-Muller N(mean, std_dev).
#[inline]
fn sample_normal(u1: f64, u2: f64, params: [f64; 2]) -> f64 {
    let [mean, std_dev] = params;
    let z = (-2.0 * u1.max(1e-12).ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    mean + z * std_dev
}

#[inline]
fn sample_at(
    seed: u64,
    idx: u64,
    bounds: SimBounds,
    dist: SimDistribution,
    tri: [f64; 3],
    nor: [f64; 2],
) -> f64 {
    let raw = match dist {
        SimDistribution::Triangular => sample_triangular(uniform_f64(seed, idx, 0), tri),
        SimDistribution::Normal => {
            sample_normal(uniform_f64(seed, idx, 0), uniform_f64(seed, idx, 1), nor)
        }
    };
    match bounds {
        SimBounds::Unbounded => raw,
        SimBounds::NonNegative => raw.max(0.0),
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let n = sorted.len() as f64;
    let rank = (p / 100.0 * n).ceil().max(1.0) as usize;
    let idx = rank.min(sorted.len()) - 1;
    sorted[idx]
}

/// Ejecuta el motor SIM validando NOSHELL, RAM, parámetros finitos, `iterations > 0` y cancelación cooperativa.
pub fn compute_sim(input: &SimInput, cancel_flag: &CancelFlag) -> ComputeResult<SimOutput> {
    validate_op(ComputeOp::Sim)?;
    if input.iterations == 0 {
        return Err(ComputeError::Invalid(
            "iterations debe ser >= 1".to_string(),
        ));
    }
    validate_sim_params(input)?;
    let est = input
        .iterations
        .checked_mul(core::mem::size_of::<f64>() as u64)
        .ok_or_else(|| ComputeError::Invalid("iteraciones demasiado grandes".to_string()))?;
    let est_usize = usize::try_from(est)
        .map_err(|_| ComputeError::RamLimitExceeded("iteraciones exceden usize".to_string()))?;
    check_ram(est_usize)?;

    let start = Instant::now();
    let total = usize::try_from(input.iterations)
        .map_err(|_| ComputeError::RamLimitExceeded("iteraciones exceden usize".to_string()))?;
    let mut values = vec![0.0f64; total];

    let seed = input.seed;
    let bounds = input.bounds;
    let dist = input.distribution;
    let tri = input.triangular;
    let nor = input.normal;

    compute_pool().install(|| -> ComputeResult<()> {
        values
            .par_chunks_mut(1024)
            .enumerate()
            .try_for_each(|(chunk_idx, chunk)| {
                cancel_flag.ensure_not_cancelled()?;
                let base = (chunk_idx as u64).saturating_mul(1024);
                for (offset, slot) in chunk.iter_mut().enumerate() {
                    let idx = base.saturating_add(offset as u64);
                    *slot = sample_at(seed, idx, bounds, dist, tri, nor);
                }
                Ok(())
            })
    })?;

    let sum: f64 = values.iter().copied().sum();
    values.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let mean = sum / (input.iterations as f64);
    let elapsed_ms = start.elapsed().as_millis();

    Ok(SimOutput {
        p10: percentile(&values, 10.0),
        p50: percentile(&values, 50.0),
        p90: percentile(&values, 90.0),
        mean,
        elapsed_ms,
        iterations_completed: input.iterations,
        backend_used: BackendUsed::CpuAvx2,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn require_ok<T>(r: ComputeResult<T>) -> T {
        match r {
            Ok(v) => v,
            Err(e) => unreachable!("operacion fallo: {e:?}"),
        }
    }

    #[test]
    fn sim_triangular_exact_inverse_cdf_and_bounds() {
        let flag = CancelFlag::new();
        let inp = SimInput {
            seed: 42,
            iterations: 4096,
            bounds: SimBounds::Unbounded,
            distribution: SimDistribution::Triangular,
            triangular: [100.0, 200.0, 300.0],
            normal: [0.0, 1.0],
        };
        let out = require_ok(compute_sim(&inp, &flag));
        assert_eq!(out.iterations_completed, 4096);
        // Media teórica de Triangular(100, 200, 300) es exactamente 200.0.
        assert!((out.mean - 200.0).abs() < 3.0, "mean={}", out.mean);
        assert!(out.p10 >= 100.0 && out.p90 <= 300.0);
        assert_eq!(out.backend_used, BackendUsed::CpuAvx2);
    }

    #[test]
    fn sim_non_negative_normal() {
        let flag = CancelFlag::new();
        let inp = SimInput {
            seed: 7,
            iterations: 1000,
            bounds: SimBounds::NonNegative,
            distribution: SimDistribution::Normal,
            triangular: [0.0, 0.0, 0.0],
            normal: [30.0, 5.0],
        };
        let out = require_ok(compute_sim(&inp, &flag));
        assert!(out.p10 >= 0.0);
        assert!((out.mean - 30.0).abs() < 2.0);
    }

    #[test]
    fn sim_rejects_zero_iterations() {
        let flag = CancelFlag::new();
        let inp = SimInput {
            seed: 1,
            iterations: 0,
            bounds: SimBounds::Unbounded,
            distribution: SimDistribution::Triangular,
            triangular: [0.0, 1.0, 2.0],
            normal: [0.0, 1.0],
        };
        let err = match compute_sim(&inp, &flag) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba E_COMPUTE_INVALID"),
        };
        assert_eq!(err.code(), "E_COMPUTE_INVALID");
    }

    #[test]
    fn sim_deterministic_bit_identical_same_seed() {
        let flag = CancelFlag::new();
        let base = SimInput {
            seed: 12345,
            iterations: 2048,
            bounds: SimBounds::Unbounded,
            distribution: SimDistribution::Triangular,
            triangular: [10.0, 50.0, 100.0],
            normal: [0.0, 1.0],
        };
        let o1 = require_ok(compute_sim(&base, &flag));
        let o2 = require_ok(compute_sim(&base, &flag));
        assert_eq!(o1.p10.to_bits(), o2.p10.to_bits());
        assert_eq!(o1.p50.to_bits(), o2.p50.to_bits());
        assert_eq!(o1.p90.to_bits(), o2.p90.to_bits());
        assert_eq!(o1.mean.to_bits(), o2.mean.to_bits());
    }

    #[test]
    fn sim_cancel_returns_timeout() {
        let flag = CancelFlag::new();
        flag.cancel();
        let inp = SimInput {
            seed: 1,
            iterations: 5000,
            bounds: SimBounds::Unbounded,
            distribution: SimDistribution::Triangular,
            triangular: [0.0, 1.0, 2.0],
            normal: [0.0, 1.0],
        };
        let err = match compute_sim(&inp, &flag) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba E_COMPUTE_TIMEOUT"),
        };
        assert_eq!(err.code(), "E_COMPUTE_TIMEOUT");
    }

    #[test]
    fn sim_rejects_non_finite_and_invalid_distribution_params() {
        let flag = CancelFlag::new();
        let bad_cases = [
            SimInput {
                seed: 1,
                iterations: 64,
                bounds: SimBounds::Unbounded,
                distribution: SimDistribution::Triangular,
                triangular: [f64::NAN, 1.0, 2.0],
                normal: [0.0, 1.0],
            },
            SimInput {
                seed: 1,
                iterations: 64,
                bounds: SimBounds::Unbounded,
                distribution: SimDistribution::Triangular,
                triangular: [10.0, 5.0, 20.0],
                normal: [0.0, 1.0],
            },
            SimInput {
                seed: 1,
                iterations: 64,
                bounds: SimBounds::Unbounded,
                distribution: SimDistribution::Normal,
                triangular: [0.0, 0.0, 0.0],
                normal: [0.0, f64::INFINITY],
            },
            SimInput {
                seed: 1,
                iterations: 64,
                bounds: SimBounds::Unbounded,
                distribution: SimDistribution::Normal,
                triangular: [0.0, 0.0, 0.0],
                normal: [0.0, -1.0],
            },
        ];
        for inp in &bad_cases {
            let err = match compute_sim(inp, &flag) {
                Err(e) => e,
                Ok(_) => unreachable!("esperaba E_COMPUTE_INVALID"),
            };
            assert_eq!(err.code(), "E_COMPUTE_INVALID");
        }
    }
}
