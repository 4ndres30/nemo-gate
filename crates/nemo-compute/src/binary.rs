#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Motor BINARY: hashing SHA-256, conteo de líneas y búsqueda de patrones
//! (AVX2 vía `nex0-kernels::simd`), encode/decode base64/hex sobre buffers
//! acotados (<= 128 MiB).

use crate::{ComputeError, ComputeResult};
use crate::guardrails::{check_ram, ComputeOp, validate_op};
use base64::engine::{general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Sub-operación del motor BINARY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinarySubOp {
    Sha256,
    CountLines,
    FindPattern,
    Base64Encode,
    Base64Decode,
    HexEncode,
    HexDecode,
}

/// Entrada del motor BINARY.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInput {
    pub op: BinarySubOp,
    /// Datos de entrada (buffer acotado <= 128 MiB).
    pub data: Vec<u8>,
    /// Patrón de búsqueda (solo `FindPattern`), como texto UTF-8.
    pub pattern: Option<String>,
    /// Máximo de hits para `FindPattern` (default 1000).
    #[serde(default)]
    pub max_hits: usize,
}

/// Salida del motor BINARY.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BinaryOutput {
    Sha256 { digest: String },
    CountLines { lines: usize },
    FindPattern { hits: Vec<usize>, count: usize },
    Base64Encode { encoded: String },
    Base64Decode { decoded: Vec<u8> },
    HexEncode { encoded: String },
    HexDecode { decoded: Vec<u8> },
}

/// Máximo de bytes para un hit individual de patrón (evita strings enormes).
const MAX_PATTERN_BYTES: usize = 64 * 1024;

/// Ejecuta el motor BINARY validando NOSHELL y el tope de RAM.
pub fn compute_binary(input: &BinaryInput) -> ComputeResult<BinaryOutput> {
    validate_op(ComputeOp::Binary)?;
    check_ram(input.data.len())?;
    if let Some(p) = &input.pattern {
        check_ram(p.len())?;
        if p.len() > MAX_PATTERN_BYTES {
            return Err(ComputeError::Invalid("patrón excede 64 KiB".to_string()));
        }
    }

    match input.op {
        BinarySubOp::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(&input.data);
            let digest = hasher.finalize();
            Ok(BinaryOutput::Sha256 {
                digest: hex::encode(digest),
            })
        }
        BinarySubOp::CountLines => Ok(BinaryOutput::CountLines {
            lines: nex0_kernels::count_newlines(&input.data),
        }),
        BinarySubOp::FindPattern => {
            let pattern = input
                .pattern
                .as_deref()
                .ok_or_else(|| ComputeError::Invalid("pattern requerido para FindPattern".to_string()))?;
            let pat_bytes = pattern.as_bytes();
            if pat_bytes.is_empty() {
                return Ok(BinaryOutput::FindPattern { hits: vec![], count: 0 });
            }
            let max_hits = input.max_hits;
            let hits = nex0_kernels::find_substring_all(&input.data, pat_bytes, max_hits);
            Ok(BinaryOutput::FindPattern {
                count: hits.len(),
                hits,
            })
        }
        BinarySubOp::Base64Encode => Ok(BinaryOutput::Base64Encode {
            encoded: general_purpose::STANDARD.encode(&input.data),
        }),
        BinarySubOp::Base64Decode => {
            let decoded = general_purpose::STANDARD.decode(&input.data).map_err(|e| {
                ComputeError::Invalid(format!("base64 decode fallo: {e}"))
            })?;
            Ok(BinaryOutput::Base64Decode { decoded })
        }
        BinarySubOp::HexEncode => Ok(BinaryOutput::HexEncode {
            encoded: hex::encode(&input.data),
        }),
        BinarySubOp::HexDecode => {
            let decoded = hex::decode(&input.data).map_err(|e| {
                ComputeError::Invalid(format!("hex decode fallo: {e}"))
            })?;
            Ok(BinaryOutput::HexDecode { decoded })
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
    fn binary_sha256_known_vector() {
        let out = require_ok_compute(compute_binary(&BinaryInput {
            op: BinarySubOp::Sha256,
            data: b"".to_vec(),
            pattern: None,
            max_hits: 1000,
        }));
        match out {
            BinaryOutput::Sha256 { digest } => {
                assert_eq!(
                    digest,
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                );
            }
            other => unreachable!("esperaba Sha256, obtuvo {other:?}"),
        }
    }

    #[test]
    fn binary_count_lines_avx2() {
        let data = b"linea1\nlinea2\nlinea3\n";
        let out = require_ok_compute(compute_binary(&BinaryInput {
            op: BinarySubOp::CountLines,
            data: data.to_vec(),
            pattern: None,
            max_hits: 1000,
        }));
        match out {
            BinaryOutput::CountLines { lines } => assert_eq!(lines, 3),
            other => unreachable!("esperaba CountLines, obtuvo {other:?}"),
        }
    }

    #[test]
    fn binary_find_pattern_avx2() {
        let data = b"abc X def X ghi X";
        let out = require_ok_compute(compute_binary(&BinaryInput {
            op: BinarySubOp::FindPattern,
            data: data.to_vec(),
            pattern: Some("X".to_string()),
            max_hits: 1000,
        }));
        match out {
            BinaryOutput::FindPattern { hits, count } => {
                assert_eq!(count, 3);
                assert_eq!(hits, vec![4, 10, 16]);
            }
            other => unreachable!("esperaba FindPattern, obtuvo {other:?}"),
        }
    }

    #[test]
    fn binary_base64_roundtrip() {
        let data = b"hello nemo-compute";
        let enc = match require_ok_compute(compute_binary(&BinaryInput {
            op: BinarySubOp::Base64Encode,
            data: data.to_vec(),
            pattern: None,
            max_hits: 1000,
        })) {
            BinaryOutput::Base64Encode { encoded } => encoded,
            other => unreachable!("{other:?}"),
        };
        let dec = match require_ok_compute(compute_binary(&BinaryInput {
            op: BinarySubOp::Base64Decode,
            data: enc.into_bytes(),
            pattern: None,
            max_hits: 1000,
        })) {
            BinaryOutput::Base64Decode { decoded } => decoded,
            other => unreachable!("{other:?}"),
        };
        assert_eq!(dec, data);
    }

    #[test]
    fn binary_hex_roundtrip() {
        let data = b"deadbeef";
        let enc = match require_ok_compute(compute_binary(&BinaryInput {
            op: BinarySubOp::HexEncode,
            data: data.to_vec(),
            pattern: None,
            max_hits: 1000,
        })) {
            BinaryOutput::HexEncode { encoded } => encoded,
            other => unreachable!("{other:?}"),
        };
        assert_eq!(enc, "6465616462656566");
        let dec = match require_ok_compute(compute_binary(&BinaryInput {
            op: BinarySubOp::HexDecode,
            data: enc.into_bytes(),
            pattern: None,
            max_hits: 1000,
        })) {
            BinaryOutput::HexDecode { decoded } => decoded,
            other => unreachable!("{other:?}"),
        };
        assert_eq!(dec, data);
    }

    #[test]
    fn binary_ram_rejects_over_128mib() {
        let huge = vec![0u8; crate::guardrails::RAM_LIMIT_BYTES + 1];
        let err = match compute_binary(&BinaryInput {
            op: BinarySubOp::Sha256,
            data: huge,
            pattern: None,
            max_hits: 1000,
        }) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba E_COMPUTE_RAM_LIMIT"),
        };
        assert_eq!(err.code(), "E_COMPUTE_RAM_LIMIT");
    }
}
