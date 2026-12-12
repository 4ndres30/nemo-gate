#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Motor EXACT: aritmética entera exacta en `i128` (cero deriva de punto flotante).
//! Soporta conversión genérica por basis points (`bps_withholding`), sumas exactas
//! y percentiles exactos sobre slices `i128`.

use crate::guardrails::{check_ram, validate_op, BackendUsed, ComputeOp};
use crate::{ComputeError, ComputeResult};
use serde::{Deserialize, Serialize};

/// Sub-operación del motor EXACT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExactOp {
    #[default]
    BpsWithholding,
    Sum,
    Percentile,
}

/// Dirección de la conversión por basis points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BpsDirection {
    #[default]
    GrossToNet,
    NetToGross,
}

/// Entrada del motor EXACT.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExactInput {
    #[serde(default)]
    pub op: ExactOp,
    #[serde(default)]
    pub direction: BpsDirection,
    /// Tasa en basis points (1 bps = 0.01%, rango 0..10000).
    #[serde(default)]
    pub rate_bps: u32,
    pub gross: Option<i128>,
    pub net: Option<i128>,
    #[serde(default)]
    pub values: Vec<i128>,
    pub percentile_p: Option<f64>,
}

/// Salida del motor EXACT.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExactOutput {
    BpsWithholding {
        gross: i128,
        net: i128,
        rate_bps: u32,
        withheld: i128,
        backend_used: BackendUsed,
    },
    Sum {
        total: i128,
        count: usize,
        backend_used: BackendUsed,
    },
    Percentile {
        value: Option<i128>,
        p: f64,
        backend_used: BackendUsed,
    },
}

/// Denominador de basis points (10000 bps = 100%).
const BPS_DENOM: i128 = 10_000;

/// Ejecuta el motor EXACT validando NOSHELL y tope de RAM.
pub fn compute_exact(input: &ExactInput) -> ComputeResult<ExactOutput> {
    validate_op(ComputeOp::Exact)?;
    let est = core::mem::size_of::<ExactInput>()
        .saturating_add(input.values.len().saturating_mul(core::mem::size_of::<i128>()));
    check_ram(est)?;

    match input.op {
        ExactOp::BpsWithholding => {
            if input.rate_bps >= 10_000 {
                return Err(ComputeError::Invalid(format!(
                    "rate_bps debe ser < 10000, obtuvo {}",
                    input.rate_bps
                )));
            }
            let factor = BPS_DENOM - i128::from(input.rate_bps);
            if factor == 0 {
                return Err(ComputeError::Invalid(
                    "rate_bps del 100% no admitido".to_string(),
                ));
            }
            let (gross, net, withheld) = match input.direction {
                BpsDirection::GrossToNet => {
                    let gross = input.gross.ok_or_else(|| {
                        ComputeError::Invalid("gross requerido para gross_to_net".to_string())
                    })?;
                    let net = gross
                        .checked_mul(factor)
                        .ok_or_else(|| {
                            ComputeError::Invalid("desbordamiento i128 en gross * factor".to_string())
                        })?
                        / BPS_DENOM;
                    let withheld = gross.checked_sub(net).ok_or_else(|| {
                        ComputeError::Invalid("desbordamiento i128 en gross - net".to_string())
                    })?;
                    (gross, net, withheld)
                }
                BpsDirection::NetToGross => {
                    let net = input.net.ok_or_else(|| {
                        ComputeError::Invalid("net requerido para net_to_gross".to_string())
                    })?;
                    let gross = net
                        .checked_mul(BPS_DENOM)
                        .ok_or_else(|| {
                            ComputeError::Invalid("desbordamiento i128 en net * 10000".to_string())
                        })?
                        / factor;
                    let withheld = gross.checked_sub(net).ok_or_else(|| {
                        ComputeError::Invalid("desbordamiento i128 en gross - net".to_string())
                    })?;
                    (gross, net, withheld)
                }
            };
            Ok(ExactOutput::BpsWithholding {
                gross,
                net,
                rate_bps: input.rate_bps,
                withheld,
                backend_used: BackendUsed::CpuAvx2,
            })
        }
        ExactOp::Sum => {
            let total = exact_sum(&input.values)?;
            Ok(ExactOutput::Sum {
                total,
                count: input.values.len(),
                backend_used: BackendUsed::CpuAvx2,
            })
        }
        ExactOp::Percentile => {
            let p = input.percentile_p.ok_or_else(|| {
                ComputeError::Invalid("percentile_p requerido para percentile".to_string())
            })?;
            let value = exact_percentile(&input.values, p)?;
            Ok(ExactOutput::Percentile {
                value,
                p,
                backend_used: BackendUsed::CpuAvx2,
            })
        }
    }
}

/// Suma exacta de un slice de enteros `i128` sin desbordamiento silencioso.
pub fn exact_sum(values: &[i128]) -> ComputeResult<i128> {
    check_ram(values.len().saturating_mul(core::mem::size_of::<i128>()))?;
    values.iter().try_fold(0i128, |acc, &v| {
        acc.checked_add(v).ok_or_else(|| {
            ComputeError::Invalid("desbordamiento i128 en suma exacta".to_string())
        })
    })
}

/// Percentil exacto sobre slice ordenado de `i128` (método nearest-rank, `p` en [0, 100]).
pub fn exact_percentile(values: &[i128], p: f64) -> ComputeResult<Option<i128>> {
    if values.is_empty() {
        return Ok(None);
    }
    if !(0.0..=100.0).contains(&p) {
        return Err(ComputeError::Invalid(format!(
            "percentil p debe estar en [0,100], obtuvo {p}"
        )));
    }
    check_ram(values.len().saturating_mul(core::mem::size_of::<i128>()))?;
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len() as f64;
    let rank = (p / 100.0 * n).ceil().max(1.0) as usize;
    let idx = rank.min(sorted.len()) - 1;
    Ok(Some(sorted[idx]))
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
    fn exact_bps_gross_to_net_and_roundtrip() {
        let out = require_ok(compute_exact(&ExactInput {
            op: ExactOp::BpsWithholding,
            direction: BpsDirection::GrossToNet,
            rate_bps: 1500,
            gross: Some(1_000_000),
            ..Default::default()
        }));
        match out {
            ExactOutput::BpsWithholding {
                gross,
                net,
                rate_bps,
                withheld,
                backend_used,
            } => {
                assert_eq!(gross, 1_000_000);
                assert_eq!(net, 850_000);
                assert_eq!(withheld, 150_000);
                assert_eq!(rate_bps, 1500);
                assert_eq!(backend_used, BackendUsed::CpuAvx2);
            }
            other => unreachable!("esperaba BpsWithholding, obtuvo {other:?}"),
        }

        let rev = require_ok(compute_exact(&ExactInput {
            op: ExactOp::BpsWithholding,
            direction: BpsDirection::NetToGross,
            rate_bps: 1500,
            net: Some(850_000),
            ..Default::default()
        }));
        match rev {
            ExactOutput::BpsWithholding { gross, net, .. } => {
                assert_eq!(gross, 1_000_000);
                assert_eq!(net, 850_000);
            }
            other => unreachable!("esperaba BpsWithholding, obtuvo {other:?}"),
        }
    }

    #[test]
    fn exact_sum_and_percentile_ops() {
        let vals = vec![10, 20, 30, 40, 50];
        assert_eq!(require_ok(exact_sum(&vals)), 150);
        assert_eq!(require_ok(exact_percentile(&vals, 50.0)), Some(30));
        assert_eq!(require_ok(exact_percentile(&vals, 90.0)), Some(50));
        assert_eq!(require_ok(exact_percentile(&[], 50.0)), None);
    }

    #[test]
    fn exact_rejects_bps_over_10000() {
        let err = match compute_exact(&ExactInput {
            op: ExactOp::BpsWithholding,
            direction: BpsDirection::GrossToNet,
            rate_bps: 10_000,
            gross: Some(100),
            ..Default::default()
        }) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba error de validacion"),
        };
        assert_eq!(err.code(), "E_COMPUTE_INVALID");
    }
}
