#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Motor MATH: estadística descriptiva, producto punto / similitud coseno,
//! multiplicación de matrices f64 y regresión lineal simple usando el pool
//! RAYON2 dedicado (2 hilos).

use crate::{ComputeError, ComputeResult};
use crate::guardrails::{check_ram, compute_pool, ComputeOp, validate_op};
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
    /// Vector principal.
    #[serde(default)]
    pub a: Vec<f64>,
    /// Vector secundario (producto punto, coseno, matmul, regresión).
    #[serde(default)]
    pub b: Vec<f64>,
    /// Matriz A (filas x cols) en fila mayor.
    #[serde(default)]
    pub matrix_a: Vec<f64>,
    /// Matriz B en fila mayor.
    #[serde(default)]
    pub matrix_b: Vec<f64>,
    /// Filas de A.
    #[serde(default)]
    pub rows_a: usize,
    /// Cols de A / filas de B.
    #[serde(default)]
    pub cols_a: usize,
    /// Cols de B.
    #[serde(default)]
    pub cols_b: usize,
}

/// Salida del motor MATH.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MathOutput {
    Scalar { value: f64 },
    Vector { values: Vec<f64> },
    Matrix { rows: usize, cols: usize, values: Vec<f64> },
    DotProduct { dot: f64 },
    CosineSimilarity { similarity: f64 },
    LinearRegression { slope: f64, intercept: f64, r2: f64 },
}

/// Umbral para considerar un vector "nulo" en coseno.
const EPS: f64 = 1e-12;

/// Ejecuta el motor MATH validando NOSHELL, RAM y usando el pool RAYON2.
pub fn compute_math(input: &MathInput) -> ComputeResult<MathOutput> {
    validate_op(ComputeOp::Math)?;
    let est_a = input.a.len().saturating_mul(core::mem::size_of::<f64>());
    let est_b = input.b.len().saturating_mul(core::mem::size_of::<f64>());
    let est_ma = input.matrix_a.len().saturating_mul(core::mem::size_of::<f64>());
    let est_mb = input.matrix_b.len().saturating_mul(core::mem::size_of::<f64>());
    check_ram(est_a.saturating_add(est_b).saturating_add(est_ma).saturating_add(est_mb))?;

    match input.op {
        MathSubOp::Mean => {
            if input.a.is_empty() {
                return Err(ComputeError::Invalid("a vacío para mean".to_string()));
            }
            let sum: f64 = compute_pool().install(|| {
                input.a.par_iter().copied().sum::<f64>()
            });
            Ok(MathOutput::Scalar { value: sum / input.a.len() as f64 })
        }
        MathSubOp::StdDev => {
            if input.a.len() < 2 {
                return Err(ComputeError::Invalid("a necesita >= 2 para std_dev".to_string()));
            }
            let mean: f64 = compute_pool().install(|| {
                input.a.par_iter().copied().sum::<f64>()
            }) / input.a.len() as f64;
            let var: f64 = compute_pool().install(|| {
                input.a.par_iter()
                    .map(|x| (x - mean).powi(2))
                    .sum::<f64>()
            }) / (input.a.len() - 1) as f64;
            Ok(MathOutput::Scalar { value: var.sqrt() })
        }
        MathSubOp::Min => {
            if input.a.is_empty() {
                return Err(ComputeError::Invalid("a vacío para min".to_string()));
            }
            let m = compute_pool().install(|| {
                input.a.iter().copied().fold(f64::MAX, |acc, x| acc.min(x))
            });
            Ok(MathOutput::Scalar { value: m })
        }
        MathSubOp::Max => {
            if input.a.is_empty() {
                return Err(ComputeError::Invalid("a vacío para max".to_string()));
            }
            let m = compute_pool().install(|| {
                input.a.iter().copied().fold(f64::MIN, |acc, x| acc.max(x))
            });
            Ok(MathOutput::Scalar { value: m })
        }
        MathSubOp::P50 | MathSubOp::P90 | MathSubOp::P95 => {
            let p = match input.op {
                MathSubOp::P50 => 50.0,
                MathSubOp::P90 => 90.0,
                MathSubOp::P95 => 95.0,
                _ => unreachable!(),
            };
            if input.a.is_empty() {
                return Err(ComputeError::Invalid("a vacío para percentil".to_string()));
            }
            let mut sorted = input.a.clone();
            sorted.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
            let n = sorted.len() as f64;
            let rank = (p / 100.0 * n).ceil().max(1.0) as usize;
            let idx = rank.min(sorted.len()) - 1;
            Ok(MathOutput::Scalar { value: sorted[idx] })
        }
        MathSubOp::DotProduct => {
            if input.a.len() != input.b.len() || input.a.is_empty() {
                return Err(ComputeError::Invalid("a y b misma longitud y no vacíos para dot".to_string()));
            }
            let dot: f64 = compute_pool().install(|| {
                input.a.par_iter().zip(&input.b).map(|(x, y)| x * y).sum::<f64>()
            });
            Ok(MathOutput::DotProduct { dot })
        }
        MathSubOp::CosineSimilarity => {
            if input.a.len() != input.b.len() || input.a.is_empty() {
                return Err(ComputeError::Invalid("a y b misma longitud y no vacíos para coseno".to_string()));
            }
            let dot = compute_pool().install(|| {
                input.a.par_iter().zip(&input.b).map(|(x, y)| x * y).sum::<f64>()
            });
            let na = compute_pool().install(|| {
                input.a.par_iter().map(|x| x * x).sum::<f64>()
            });
            let nb = compute_pool().install(|| {
                input.b.par_iter().map(|y| y * y).sum::<f64>()
            });
            let denom = na.sqrt() * nb.sqrt();
            let sim = if denom < EPS { 0.0 } else { dot / denom };
            Ok(MathOutput::CosineSimilarity { similarity: sim })
        }
        MathSubOp::MatMul => {
            if input.rows_a == 0 || input.cols_a == 0 || input.cols_b == 0 {
                return Err(ComputeError::Invalid("dimensiones de matriz inválidas".to_string()));
            }
            if input.matrix_a.len() != input.rows_a * input.cols_a
                || input.matrix_b.len() != input.cols_a * input.cols_b
            {
                return Err(ComputeError::Invalid("tamaño de matriz no coincide con dimensiones".to_string()));
            }
            let result: Vec<f64> = compute_pool().install(|| {
                (0..input.rows_a)
                    .into_par_iter()
                    .map(|i| {
                        (0..input.cols_b)
                            .map(move |j| {
                                (0..input.cols_a)
                                    .map(|k| input.matrix_a[i * input.cols_a + k] * input.matrix_b[k * input.cols_b + j])
                                    .sum::<f64>()
                            })
                            .collect::<Vec<f64>>()
                    })
                    .collect::<Vec<Vec<f64>>>()
                    .into_iter()
                    .flatten()
                    .collect()
            });
            Ok(MathOutput::Matrix { rows: input.rows_a, cols: input.cols_b, values: result })
        }
        MathSubOp::LinearRegression => {
            if input.a.len() != input.b.len() || input.a.len() < 2 {
                return Err(ComputeError::Invalid("a y b misma longitud >= 2 para regresión".to_string()));
            }
            let n = input.a.len() as f64;
            let sum_x = compute_pool().install(|| input.a.par_iter().copied().sum::<f64>());
            let sum_y = compute_pool().install(|| input.b.par_iter().copied().sum::<f64>());
            let sum_xy = compute_pool().install(|| {
                input.a.par_iter().zip(&input.b).map(|(x, y)| x * y).sum::<f64>()
            });
            let sum_x2 = compute_pool().install(|| {
                input.a.par_iter().map(|x| x * x).sum::<f64>()
            });
            let denom = n * sum_x2 - sum_x * sum_x;
            if denom.abs() < EPS {
                return Err(ComputeError::Invalid("varianza de x cero en regresión".to_string()));
            }
            let slope = (n * sum_xy - sum_x * sum_y) / denom;
            let intercept = (sum_y - slope * sum_x) / n;
            // r^2
            let y_mean = sum_y / n;
            let ss_res = compute_pool().install(|| {
                input.a.par_iter().zip(&input.b).map(|(x, y)| {
                    let y_hat = slope * x + intercept;
                    (y - y_hat).powi(2)
                }).sum::<f64>()
            });
            let ss_tot = compute_pool().install(|| {
                input.b.par_iter().map(|y| (y - y_mean).powi(2)).sum::<f64>()
            });
            let r2 = if ss_tot.abs() < EPS { 1.0 } else { 1.0 - ss_res / ss_tot };
            Ok(MathOutput::LinearRegression { slope, intercept, r2 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn require_ok_compute<T>(r: ComputeResult<T>) -> T {
        match r {
            Ok(v) => v,
            Err(e) => unreachable!("operacion fallo: {e:?}"),
        }
    }

    #[test]
    fn math_mean_std_min_max() {
        let a = vec![1.0, 2.0, 3.0, 4.0, 5.0];
        let mean = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::Mean,
            a: a.clone(),
            ..Default::default()
        })) {
            MathOutput::Scalar { value } => value,
            o => unreachable!("{o:?}"),
        };
        assert!((mean - 3.0).abs() < 1e-9);
        let std = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::StdDev,
            a: a.clone(),
            ..Default::default()
        })) {
            MathOutput::Scalar { value } => value,
            o => unreachable!("{o:?}"),
        };
        assert!((std - 1.5811388300841898).abs() < 1e-6);
        let mn = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::Min,
            a: a.clone(),
            ..Default::default()
        })) {
            MathOutput::Scalar { value } => value,
            o => unreachable!("{o:?}"),
        };
        assert_eq!(mn, 1.0);
        let mx = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::Max,
            a,
            ..Default::default()
        })) {
            MathOutput::Scalar { value } => value,
            o => unreachable!("{o:?}"),
        };
        assert_eq!(mx, 5.0);
    }

    #[test]
    fn math_percentiles() {
        let a = vec![10.0, 20.0, 30.0, 40.0, 50.0];
        let p50 = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::P50,
            a: a.clone(),
            ..Default::default()
        })) {
            MathOutput::Scalar { value } => value,
            o => unreachable!("{o:?}"),
        };
        assert_eq!(p50, 30.0);
        let p90 = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::P90,
            a,
            ..Default::default()
        })) {
            MathOutput::Scalar { value } => value,
            o => unreachable!("{o:?}"),
        };
        assert_eq!(p90, 50.0);
    }

    #[test]
    fn math_dot_and_cosine() {
        let a = vec![1.0, 2.0, 3.0];
        let b = vec![4.0, 5.0, 6.0];
        let dot = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::DotProduct,
            a: a.clone(),
            b: b.clone(),
            ..Default::default()
        })) {
            MathOutput::DotProduct { dot } => dot,
            o => unreachable!("{o:?}"),
        };
        assert_eq!(dot, 32.0);
        let cos = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::CosineSimilarity,
            a,
            b,
            ..Default::default()
        })) {
            MathOutput::CosineSimilarity { similarity } => similarity,
            o => unreachable!("{o:?}"),
        };
        assert!((cos - 0.9746318461970762).abs() < 1e-6);
    }

    #[test]
    fn math_matmul() {
        let a = vec![1.0, 2.0, 3.0, 4.0]; // 2x2
        let b = vec![5.0, 6.0, 7.0, 8.0]; // 2x2
        let out = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::MatMul,
            matrix_a: a,
            matrix_b: b,
            rows_a: 2,
            cols_a: 2,
            cols_b: 2,
            ..Default::default()
        })) {
            MathOutput::Matrix { rows, cols, values } => (rows, cols, values),
            o => unreachable!("{o:?}"),
        };
        assert_eq!((out.0, out.1), (2, 2));
        assert_eq!(out.2, vec![19.0, 22.0, 43.0, 50.0]);
    }

    #[test]
    fn math_linear_regression() {
        // y = 2x + 1 exacto
        let x = vec![1.0, 2.0, 3.0, 4.0, 5.0];
        let y = vec![3.0, 5.0, 7.0, 9.0, 11.0];
        let out = match require_ok_compute(compute_math(&MathInput {
            op: MathSubOp::LinearRegression,
            a: x,
            b: y,
            ..Default::default()
        })) {
            MathOutput::LinearRegression { slope, intercept, r2 } => (slope, intercept, r2),
            o => unreachable!("{o:?}"),
        };
        assert!((out.0 - 2.0).abs() < 1e-6);
        assert!((out.1 - 1.0).abs() < 1e-6);
        assert!((out.2 - 1.0).abs() < 1e-6);
    }

    #[test]
    fn math_ram_rejects_huge() {
        let huge: Vec<f64> = vec![0.0; crate::guardrails::RAM_LIMIT_BYTES / 8 + 1];
        let err = match compute_math(&MathInput {
            op: MathSubOp::Mean,
            a: huge,
            ..Default::default()
        }) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba E_COMPUTE_RAM_LIMIT"),
        };
        assert_eq!(err.code(), "E_COMPUTE_RAM_LIMIT");
    }
}
