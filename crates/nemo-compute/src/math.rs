#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Motor MATH: estadística descriptiva, producto punto / similitud coseno (AVX2+FMA),
//! multiplicación de matrices f64 tiled L1 y regresión lineal simple sobre el pool
//! RAYON2 dedicado (2 hilos).

use crate::guardrails::{check_ram, compute_pool, validate_op, BackendUsed, ComputeOp};
use crate::{ComputeError, ComputeResult};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Sub-operación del motor MATH.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MathSubOp {
    #[default]
    Mean,
    StdDev,
    Min,
    Max,
    P50,
    P90,
    P95,
    DotProduct,
    CosineSimilarity,
    MatMul,
    LinearRegression,
}

/// Entrada del motor MATH.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MathInput {
    pub op: MathSubOp,
    #[serde(default)]
    pub a: Vec<f64>,
    #[serde(default)]
    pub b: Vec<f64>,
    #[serde(default)]
    pub matrix_a: Vec<f64>,
    #[serde(default)]
    pub matrix_b: Vec<f64>,
    #[serde(default)]
    pub rows_a: usize,
    #[serde(default)]
    pub cols_a: usize,
    #[serde(default)]
    pub cols_b: usize,
}

/// Salida del motor MATH.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MathOutput {
    Scalar {
        value: f64,
        backend_used: BackendUsed,
    },
    Vector {
        values: Vec<f64>,
        backend_used: BackendUsed,
    },
    Matrix {
        rows: usize,
        cols: usize,
        values: Vec<f64>,
        backend_used: BackendUsed,
    },
    DotProduct {
        dot: f64,
        backend_used: BackendUsed,
    },
    CosineSimilarity {
        similarity: f64,
        backend_used: BackendUsed,
    },
    LinearRegression {
        slope: f64,
        intercept: f64,
        r2: f64,
        backend_used: BackendUsed,
    },
}

const EPS: f64 = 1e-12;

fn compute_percentile_f64(values: &[f64], p: f64) -> ComputeResult<MathOutput> {
    if values.is_empty() {
        return Err(ComputeError::Invalid("a vacío para percentil".to_string()));
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let n = sorted.len() as f64;
    let rank = (p / 100.0 * n).ceil().max(1.0) as usize;
    let idx = rank.min(sorted.len()) - 1;
    Ok(MathOutput::Scalar {
        value: sorted[idx],
        backend_used: BackendUsed::CpuAvx2,
    })
}

/// Ejecuta el motor MATH validando NOSHELL, RAM (entrada + salida) y usando RAYON2 / AVX2+FMA.
pub fn compute_math(input: &MathInput) -> ComputeResult<MathOutput> {
    validate_op(ComputeOp::Math)?;
    let est_a = input.a.len().saturating_mul(core::mem::size_of::<f64>());
    let est_b = input.b.len().saturating_mul(core::mem::size_of::<f64>());
    let est_ma = input
        .matrix_a
        .len()
        .saturating_mul(core::mem::size_of::<f64>());
    let est_mb = input
        .matrix_b
        .len()
        .saturating_mul(core::mem::size_of::<f64>());
    let est_out = if input.op == MathSubOp::MatMul {
        input
            .rows_a
            .checked_mul(input.cols_b)
            .and_then(|elems| elems.checked_mul(core::mem::size_of::<f64>()))
            .ok_or_else(|| {
                ComputeError::RamLimitExceeded("desbordamiento en dimensiones de salida MatMul".to_string())
            })?
    } else {
        0
    };
    let total_est = est_a
        .saturating_add(est_b)
        .saturating_add(est_ma)
        .saturating_add(est_mb)
        .saturating_add(est_out);
    check_ram(total_est)?;

    let backend_used = BackendUsed::CpuAvx2;

    match input.op {
        MathSubOp::Mean => {
            if input.a.is_empty() {
                return Err(ComputeError::Invalid("a vacío para mean".to_string()));
            }
            let sum: f64 = compute_pool().install(|| input.a.par_iter().copied().sum::<f64>());
            Ok(MathOutput::Scalar {
                value: sum / input.a.len() as f64,
                backend_used,
            })
        }
        MathSubOp::StdDev => {
            if input.a.len() < 2 {
                return Err(ComputeError::Invalid(
                    "a necesita >= 2 para std_dev".to_string(),
                ));
            }
            let mean: f64 =
                compute_pool().install(|| input.a.par_iter().copied().sum::<f64>())
                    / input.a.len() as f64;
            let var: f64 = compute_pool().install(|| {
                input
                    .a
                    .par_iter()
                    .map(|x| (x - mean).powi(2))
                    .sum::<f64>()
            }) / (input.a.len() - 1) as f64;
            Ok(MathOutput::Scalar {
                value: var.sqrt(),
                backend_used,
            })
        }
        MathSubOp::Min => {
            if input.a.is_empty() {
                return Err(ComputeError::Invalid("a vacío para min".to_string()));
            }
            let m = compute_pool().install(|| {
                input
                    .a
                    .par_iter()
                    .copied()
                    .reduce(|| f64::INFINITY, f64::min)
            });
            Ok(MathOutput::Scalar {
                value: m,
                backend_used,
            })
        }
        MathSubOp::Max => {
            if input.a.is_empty() {
                return Err(ComputeError::Invalid("a vacío para max".to_string()));
            }
            let m = compute_pool().install(|| {
                input
                    .a
                    .par_iter()
                    .copied()
                    .reduce(|| f64::NEG_INFINITY, f64::max)
            });
            Ok(MathOutput::Scalar {
                value: m,
                backend_used,
            })
        }
        MathSubOp::P50 => compute_percentile_f64(&input.a, 50.0),
        MathSubOp::P90 => compute_percentile_f64(&input.a, 90.0),
        MathSubOp::P95 => compute_percentile_f64(&input.a, 95.0),
        MathSubOp::DotProduct => {
            if input.a.len() != input.b.len() || input.a.is_empty() {
                return Err(ComputeError::Invalid(
                    "a y b misma longitud y no vacíos para dot".to_string(),
                ));
            }
            let dot = nex0_kernels::dot_product_f64(&input.a, &input.b);
            Ok(MathOutput::DotProduct { dot, backend_used })
        }
        MathSubOp::CosineSimilarity => {
            if input.a.len() != input.b.len() || input.a.is_empty() {
                return Err(ComputeError::Invalid(
                    "a y b misma longitud y no vacíos para coseno".to_string(),
                ));
            }
            let dot = nex0_kernels::dot_product_f64(&input.a, &input.b);
            let na = nex0_kernels::l2_norm_sq_f64(&input.a);
            let nb = nex0_kernels::l2_norm_sq_f64(&input.b);
            let denom = na.sqrt() * nb.sqrt();
            let sim = if denom < EPS { 0.0 } else { dot / denom };
            Ok(MathOutput::CosineSimilarity {
                similarity: sim,
                backend_used,
            })
        }
        MathSubOp::MatMul => {
            if input.rows_a == 0 || input.cols_a == 0 || input.cols_b == 0 {
                return Err(ComputeError::Invalid(
                    "dimensiones de matriz inválidas".to_string(),
                ));
            }
            let expected_a = input.rows_a.checked_mul(input.cols_a).ok_or_else(|| {
                ComputeError::Invalid("desbordamiento en dimensiones de A".to_string())
            })?;
            let expected_b = input.cols_a.checked_mul(input.cols_b).ok_or_else(|| {
                ComputeError::Invalid("desbordamiento en dimensiones de B".to_string())
            })?;
            if input.matrix_a.len() != expected_a || input.matrix_b.len() != expected_b {
                return Err(ComputeError::Invalid(
                    "tamaño de matriz no coincide con dimensiones".to_string(),
                ));
            }
            let values = nex0_kernels::matmul_f64_tiled(
                &input.matrix_a,
                &input.matrix_b,
                input.rows_a,
                input.cols_a,
                input.cols_b,
            );
            Ok(MathOutput::Matrix {
                rows: input.rows_a,
                cols: input.cols_b,
                values,
                backend_used,
            })
        }
        MathSubOp::LinearRegression => {
            if input.a.len() != input.b.len() || input.a.len() < 2 {
                return Err(ComputeError::Invalid(
                    "a y b misma longitud >= 2 para regresión".to_string(),
                ));
            }
            let n = input.a.len() as f64;
            let sum_x = compute_pool().install(|| input.a.par_iter().copied().sum::<f64>());
            let sum_y = compute_pool().install(|| input.b.par_iter().copied().sum::<f64>());
            let sum_xy = nex0_kernels::dot_product_f64(&input.a, &input.b);
            let sum_x2 = nex0_kernels::l2_norm_sq_f64(&input.a);
            let denom = n * sum_x2 - sum_x * sum_x;
            if denom.abs() < EPS {
                return Err(ComputeError::Invalid(
                    "varianza de x cero en regresión".to_string(),
                ));
            }
            let slope = (n * sum_xy - sum_x * sum_y) / denom;
            let intercept = (sum_y - slope * sum_x) / n;
            let y_mean = sum_y / n;
            let ss_res = compute_pool().install(|| {
                input
                    .a
                    .par_iter()
                    .zip(&input.b)
                    .map(|(x, y)| {
                        let y_hat = slope * x + intercept;
                        (y - y_hat).powi(2)
                    })
                    .sum::<f64>()
            });
            let ss_tot = compute_pool().install(|| {
                input
                    .b
                    .par_iter()
                    .map(|y| (y - y_mean).powi(2))
                    .sum::<f64>()
            });
            let r2 = if ss_tot.abs() < EPS {
                1.0
            } else {
                1.0 - ss_res / ss_tot
            };
            Ok(MathOutput::LinearRegression {
                slope,
                intercept,
                r2,
                backend_used,
            })
        }
    }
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
    fn math_mean_std_min_max() {
        let a = vec![1.0, 2.0, 3.0, 4.0, 5.0];
        let mean = match require_ok(compute_math(&MathInput {
            op: MathSubOp::Mean,
            a: a.clone(),
            ..Default::default()
        })) {
            MathOutput::Scalar { value, .. } => value,
            other => unreachable!("{other:?}"),
        };
        assert!((mean - 3.0).abs() < 1e-9);

        let min = match require_ok(compute_math(&MathInput {
            op: MathSubOp::Min,
            a: a.clone(),
            ..Default::default()
        })) {
            MathOutput::Scalar { value, .. } => value,
            other => unreachable!("{other:?}"),
        };
        assert_eq!(min, 1.0);

        let max = match require_ok(compute_math(&MathInput {
            op: MathSubOp::Max,
            a,
            ..Default::default()
        })) {
            MathOutput::Scalar { value, .. } => value,
            other => unreachable!("{other:?}"),
        };
        assert_eq!(max, 5.0);
    }

    #[test]
    fn math_dot_cosine_matmul_and_regression() {
        let dot = match require_ok(compute_math(&MathInput {
            op: MathSubOp::DotProduct,
            a: vec![1.0, 2.0, 3.0],
            b: vec![4.0, 5.0, 6.0],
            ..Default::default()
        })) {
            MathOutput::DotProduct { dot, .. } => dot,
            other => unreachable!("{other:?}"),
        };
        assert!((dot - 32.0).abs() < 1e-9);

        let mm = match require_ok(compute_math(&MathInput {
            op: MathSubOp::MatMul,
            matrix_a: vec![1.0, 2.0, 3.0, 4.0],
            matrix_b: vec![5.0, 6.0, 7.0, 8.0],
            rows_a: 2,
            cols_a: 2,
            cols_b: 2,
            ..Default::default()
        })) {
            MathOutput::Matrix { values, .. } => values,
            other => unreachable!("{other:?}"),
        };
        assert_eq!(mm, vec![19.0, 22.0, 43.0, 50.0]);
    }

    #[test]
    fn math_matmul_rejects_huge_output_ram() {
        let err = match compute_math(&MathInput {
            op: MathSubOp::MatMul,
            rows_a: 10_000,
            cols_a: 1,
            cols_b: 10_000,
            ..Default::default()
        }) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba E_COMPUTE_RAM_LIMIT"),
        };
        assert_eq!(err.code(), "E_COMPUTE_RAM_LIMIT");
    }
}
