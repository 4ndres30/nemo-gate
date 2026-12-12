#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Motor EXACT: aritmética entera exacta en `i128` (cero deriva float).
//! Cálculo de boleta de honorarios Chile Ley 21.133 (bruto ↔ líquido con
//! retención en basis points), sumas/totales exactos y percentiles.

use crate::{ComputeError, ComputeResult};
use crate::guardrails::{check_ram, ComputeOp, validate_op};
use serde::{Deserialize, Serialize};

/// Modo de conversión bruto ↔ líquido.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExactMode {
    GrossToNet,
    NetToGross,
}

/// Entrada del motor EXACT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExactInput {
    pub mode: ExactMode,
    /// Retención en basis points (1 bps = 0.01%). Ej. 1525 o 1600.
    pub retencion_bps: u32,
    pub bruto: Option<i128>,
    pub liquido: Option<i128>,
}

/// Salida del motor EXACT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExactOutput {
    pub bruto: i128,
    pub liquido: i128,
    pub retencion_bps: u32,
    pub retencion_monto: i128,
}

/// Denominador de basis points (10000 bps = 100%).
const BPS_DENOM: i128 = 10_000;

/// Ejecuta el motor EXACT validando el guardrail NOSHELL y el tope de RAM.
pub fn compute_exact(input: &ExactInput) -> ComputeResult<ExactOutput> {
    validate_op(ComputeOp::Exact)?;
    // Costo estimado: estructura pequeña, sin buffers grandes.
    check_ram(core::mem::size_of::<ExactInput>())?;

    if input.retencion_bps >= 10000 {
        return Err(ComputeError::Invalid(format!(
            "retencion_bps debe ser < 10000, obtuvo {}",
            input.retencion_bps
        )));
    }
    let factor = BPS_DENOM - input.retencion_bps as i128;
    if factor == 0 {
        return Err(ComputeError::Invalid("retencion_bps del 100% no admitida".to_string()));
    }

    let (bruto, liquido, retencion_monto) = match input.mode {
        ExactMode::GrossToNet => {
            let bruto = input
                .bruto
                .ok_or_else(|| ComputeError::Invalid("bruto requerido para GrossToNet".to_string()))?;
            check_i128_mul(bruto, factor)?;
            let liquido = bruto.checked_mul(factor).ok_or_else(|| {
                ComputeError::Invalid("desbordamiento i128 en bruto * factor".to_string())
            })? / BPS_DENOM;
            let retencion_monto = bruto - liquido;
            (bruto, liquido, retencion_monto)
        }
        ExactMode::NetToGross => {
            let liquido = input
                .liquido
                .ok_or_else(|| ComputeError::Invalid("liquido requerido para NetToGross".to_string()))?;
            check_i128_mul(liquido, BPS_DENOM)?;
            let bruto = liquido.checked_mul(BPS_DENOM).ok_or_else(|| {
                ComputeError::Invalid("desbordamiento i128 en liquido * 10000".to_string())
            })? / factor;
            let retencion_monto = bruto - liquido;
            (bruto, liquido, retencion_monto)
        }
    };

    Ok(ExactOutput {
        bruto,
        liquido,
        retencion_bps: input.retencion_bps,
        retencion_monto,
    })
}

/// Suma exacta de un array de enteros i128 (sin desbordamiento silencioso).
pub fn exact_sum(values: &[i128]) -> ComputeResult<i128> {
    check_ram(values.len().saturating_mul(core::mem::size_of::<i128>()))?;
    values
        .iter()
        .try_fold(0i128, |acc, &v| acc.checked_add(v).ok_or_else(|| {
            ComputeError::Invalid("desbordamiento i128 en suma exacta".to_string())
        }))
}

/// Percentil exacto sobre array ordenado de i128 (método nearest-rank).
/// `p` en [0, 100].
pub fn exact_percentile(values: &[i128], p: f64) -> ComputeResult<Option<i128>> {
    if values.is_empty() {
        return Ok(None);
    }
    if !(0.0..=100.0).contains(&p) {
        return Err(ComputeError::Invalid(format!("percentil p debe estar en [0,100], obtuvo {p}")));
    }
    check_ram(values.len().saturating_mul(core::mem::size_of::<i128>()))?;
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len() as f64;
    let rank = (p / 100.0 * n).ceil().max(1.0) as usize;
    let idx = rank.min(n as usize) - 1;
    Ok(Some(sorted[idx]))
}

/// Verifica multiplicación i128 sin desbordamiento (helper interno).
fn check_i128_mul(a: i128, b: i128) -> ComputeResult<()> {
    let _ = a.checked_mul(b).ok_or_else(|| {
        ComputeError::Invalid("desbordamiento i128 en multiplicación".to_string())
    })?;
    Ok(())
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

    fn bruto_a_liquido(bruto: i128, bps: u32) -> ComputeResult<ExactOutput> {
        compute_exact(&ExactInput {
            mode: ExactMode::GrossToNet,
            retencion_bps: bps,
            bruto: Some(bruto),
            liquido: None,
        })
    }

    fn liquido_a_bruto(liquido: i128, bps: u32) -> ComputeResult<ExactOutput> {
        compute_exact(&ExactInput {
            mode: ExactMode::NetToGross,
            retencion_bps: bps,
            bruto: None,
            liquido: Some(liquido),
        })
    }

    #[test]
    fn exact_ley_21133_bps_1525_gross_to_net() {
        let out = require_ok_compute(bruto_a_liquido(1_000_000, 1525));
        assert_eq!(out.bruto, 1_000_000);
        assert_eq!(out.liquido, 847_500);
        assert_eq!(out.retencion_monto, 152_500);
        assert_eq!(out.retencion_bps, 1525);
    }

    #[test]
    fn exact_ley_21133_bps_1600_gross_to_net() {
        let out = require_ok_compute(bruto_a_liquido(1_000_000, 1600));
        assert_eq!(out.liquido, 840_000);
        assert_eq!(out.retencion_monto, 160_000);
    }

    #[test]
    fn exact_ley_21133_net_to_gross_roundtrip_1525() {
        let out = require_ok_compute(liquido_a_bruto(847_500, 1525));
        assert_eq!(out.bruto, 1_000_000);
        assert_eq!(out.liquido, 847_500);
    }

    #[test]
    fn exact_ley_21133_net_to_gross_roundtrip_1600() {
        let out = require_ok_compute(liquido_a_bruto(840_000, 1600));
        assert_eq!(out.bruto, 1_000_000);
        assert_eq!(out.liquido, 840_000);
    }

    #[test]
    fn exact_sum_and_percentile() {
        let vals = vec![10, 20, 30, 40, 50];
        assert_eq!(require_ok_compute(exact_sum(&vals)), 150);
        assert_eq!(require_ok_compute(exact_percentile(&vals, 50.0)), Some(30));
        assert_eq!(require_ok_compute(exact_percentile(&vals, 90.0)), Some(50));
        assert_eq!(require_ok_compute(exact_percentile(&[], 50.0)), None);
    }

    #[test]
    fn exact_rejects_bps_over_10000() {
        let err = match bruto_a_liquido(100, 10000) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba error de validacion"),
        };
        assert_eq!(err.code(), "E_COMPUTE_INVALID");
    }
}
