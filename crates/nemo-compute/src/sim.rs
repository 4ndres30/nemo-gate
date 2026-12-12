#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Motor SIM: simulador Monte Carlo determinista con semilla
//! (`seed: u64`, `iterations`), escenarios de flujo de caja / sesiones
//! clínicas con distribución triangular o normal Box-Muller, devolviendo
//! `p10`, `p50`, `p90`, `mean` y `elapsed_ms`. Chequea `cancel_flag` cada
//! 1024 iteraciones para cumplir `nc_timeout_kill`.

use crate::{ComputeError, ComputeResult};
use crate::guardrails::{check_ram, ComputeOp, validate_op};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::time::Instant;

/// Escenario de simulación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimScenario {
    CashFlow,
    ClinicalSession,
}

/// Distribución de muestreo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimDistribution {
    Triangular,
    Normal,
}

/// Entrada del motor SIM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimInput {
    pub seed: u64,
    pub iterations: u64,
    pub scenario: SimScenario,
    pub distribution: SimDistribution,
    /// Parámetros triangular: [min, mode, max].
    #[serde(default)]
    pub triangular: [f64; 3],
    /// Parámetros normal: [mean, std_dev].
    #[serde(default)]
    pub normal: [f64; 3],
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
}

/// RNG determinista xorshift64* (sin dependencias externas).
struct SimpleRng {
    state: u64,
}

impl SimpleRng {
    fn new(seed: u64) -> Self {
        let state = if seed == 0 { 0x9E3779B97F4A7C15 } else { seed };
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }

    /// Uniforme en [0, 1).
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() as f64) / (u64::MAX as f64)
    }
}

/// Muestra de distribución triangular (CDF inversa).
fn triangular(rng: &mut SimpleRng, params: [f64; 3]) -> f64 {
    let [min, mode, max] = params;
    if max <= min {
        return min;
    }
    let u = rng.next_f64();
    let c = (mode - min) / (max - min);
    if u < c {
        min + (u * c * (max - min) * (mode - min)).sqrt()
    } else {
        max - ((1.0 - u) * (1.0 - c) * (max - min) * (max - mode)).sqrt()
    }
}

/// Muestra de distribución normal Box-Muller N(mean, std_dev).
fn normal(rng: &mut SimpleRng, params: [f64; 3]) -> f64 {
    let [mean, std_dev, _] = params;
    let u1 = rng.next_f64();
    let u2 = rng.next_f64();
    let z = (-2.0 * u1.max(1e-12).ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    mean + z * std_dev
}

/// Muestra según el escenario y distribución.
fn sample(rng: &mut SimpleRng, scenario: SimScenario, dist: SimDistribution, tri: [f64; 3], nor: [f64; 3]) -> f64 {
    match dist {
        SimDistribution::Triangular => match scenario {
            SimScenario::CashFlow => triangular(rng, tri),
            SimScenario::ClinicalSession => triangular(rng, tri).abs(),
        },
        SimDistribution::Normal => match scenario {
            SimScenario::CashFlow => normal(rng, nor),
            SimScenario::ClinicalSession => normal(rng, nor).abs(),
        },
    }
}

/// Percentil nearest-rank sobre vector ordenado.
fn percentile(sorted: &[f64], p: f64) -> f64 {
    let n = sorted.len() as f64;
    let rank = (p / 100.0 * n).ceil().max(1.0) as usize;
    let idx = rank.min(sorted.len()) - 1;
    sorted[idx]
}

/// Ejecuta el motor SIM validando NOSHELL, RAM y timeout cooperativo.
pub fn compute_sim(input: &SimInput, cancel_flag: &crate::guardrails::CancelFlag) -> ComputeResult<SimOutput> {
    validate_op(ComputeOp::Sim)?;
    let est = input
        .iterations
        .checked_mul(core::mem::size_of::<f64>() as u64)
        .ok_or_else(|| ComputeError::Invalid("iteraciones demasiado grandes".to_string()))?;
    check_ram(est as usize)?;

    let start = Instant::now();
    let mut rng = SimpleRng::new(input.seed);
    let mut values: Vec<f64> = Vec::with_capacity(input.iterations as usize);
    let mut sum: f64 = 0.0;

    let mut i: u64 = 0;
    while i < input.iterations {
        if i.is_multiple_of(1024) {
            cancel_flag.ensure_not_cancelled()?;
        }
        let v = sample(&mut rng, input.scenario, input.distribution, input.triangular, input.normal);
        sum += v;
        values.push(v);
        i += 1;
    }

    values.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let mean = sum / input.iterations as f64;
    let elapsed = start.elapsed().as_millis();

    Ok(SimOutput {
        p10: percentile(&values, 10.0),
        p50: percentile(&values, 50.0),
        p90: percentile(&values, 90.0),
        mean,
        elapsed_ms: elapsed,
        iterations_completed: i,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guardrails::CancelFlag;

    fn require_ok_compute<T>(r: ComputeResult<T>) -> T {
        match r {
            Ok(v) => v,
            Err(e) => unreachable!("operacion fallo: {e:?}"),
        }
    }

    #[test]
    fn sim_cash_flow_triangular_deterministic() {
        let flag = CancelFlag::new();
        let inp = SimInput {
            seed: 42,
            iterations: 1000,
            scenario: SimScenario::CashFlow,
            distribution: SimDistribution::Triangular,
            triangular: [100.0, 200.0, 300.0],
            normal: [0.0, 1.0, 0.0],
        };
        let out = require_ok_compute(compute_sim(&inp, &flag));
        assert_eq!(out.iterations_completed, 1000);
        assert!(out.p10 > 0.0);
        assert!(out.p50 >= out.p10);
        assert!(out.p90 >= out.p50);
        assert!(out.mean > 0.0);
    }

    #[test]
    fn sim_clinical_session_normal_positive() {
        let flag = CancelFlag::new();
        let inp = SimInput {
            seed: 7,
            iterations: 500,
            scenario: SimScenario::ClinicalSession,
            distribution: SimDistribution::Normal,
            triangular: [0.0, 0.0, 0.0],
            normal: [30.0, 5.0, 0.0],
        };
        let out = require_ok_compute(compute_sim(&inp, &flag));
        assert_eq!(out.iterations_completed, 500);
        assert!(out.p10 >= 0.0);
        assert!((out.mean - 30.0).abs() < 10.0);
    }

    #[test]
    fn sim_deterministic_same_seed() {
        let flag = CancelFlag::new();
        let base = SimInput {
            seed: 123,
            iterations: 300,
            scenario: SimScenario::CashFlow,
            distribution: SimDistribution::Triangular,
            triangular: [10.0, 50.0, 100.0],
            normal: [0.0, 1.0, 0.0],
        };
        let o1 = require_ok_compute(compute_sim(&base, &flag));
        let o2 = require_ok_compute(compute_sim(&base, &flag));
        assert_eq!(o1.p10, o2.p10);
        assert_eq!(o1.p50, o2.p50);
        assert_eq!(o1.p90, o2.p90);
        assert_eq!(o1.mean, o2.mean);
    }

    #[test]
    fn sim_cancel_returns_timeout() {
        let flag = CancelFlag::new();
        flag.cancel();
        let inp = SimInput {
            seed: 1,
            iterations: 5000,
            scenario: SimScenario::CashFlow,
            distribution: SimDistribution::Triangular,
            triangular: [0.0, 0.0, 0.0],
            normal: [0.0, 0.0, 0.0],
        };
        let err = match compute_sim(&inp, &flag) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba E_COMPUTE_TIMEOUT"),
        };
        assert_eq!(err.code(), "E_COMPUTE_TIMEOUT");
    }

    #[test]
    fn sim_ram_rejects_huge_iterations() {
        let flag = CancelFlag::new();
        let inp = SimInput {
            seed: 1,
            iterations: (crate::guardrails::RAM_LIMIT_BYTES / 8 + 1) as u64,
            scenario: SimScenario::CashFlow,
            distribution: SimDistribution::Triangular,
            triangular: [0.0, 0.0, 0.0],
            normal: [0.0, 0.0, 0.0],
        };
        let err = match compute_sim(&inp, &flag) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba E_COMPUTE_RAM_LIMIT"),
        };
        assert_eq!(err.code(), "E_COMPUTE_RAM_LIMIT");
    }
}
