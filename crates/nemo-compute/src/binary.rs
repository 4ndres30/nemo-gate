#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Motor BINARY: hashing SHA-256, conteo de líneas y búsqueda de patrones
//! (AVX2 vía `nex0-kernels::simd`), encode/decode base64/hex sobre buffers
//! acotados (<= 128 MiB incluyendo buffer de salida).

use crate::guardrails::{check_ram, validate_op, BackendUsed, ComputeOp};
use crate::{ComputeError, ComputeResult};
use base64::engine::{general_purpose, Engine as _};
use serde::{Deserialize, Deserializer, Serialize};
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

/// Deserializador flexible para `data`: acepta string Base64 (contrato JSON Schema MCP)
/// o un arreglo de bytes (`Vec<u8>`).
fn deserialize_base64_or_bytes<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Base64OrBytes {
        B64(String),
        Bytes(Vec<u8>),
    }
    match Base64OrBytes::deserialize(deserializer)? {
        Base64OrBytes::B64(s) => general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom),
        Base64OrBytes::Bytes(b) => Ok(b),
    }
}

/// Entrada del motor BINARY.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInput {
    pub op: BinarySubOp,
    /// Datos de entrada (Base64 string en MCP o bytes crudos, <= 128 MiB).
    #[serde(deserialize_with = "deserialize_base64_or_bytes")]
    pub data: Vec<u8>,
    /// Patrón de búsqueda (solo `FindPattern`), como texto UTF-8.
    pub pattern: Option<String>,
    /// Máximo de hits para `FindPattern` (0 => 1000 por defecto).
    #[serde(default)]
    pub max_hits: usize,
}

/// Salida del motor BINARY.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BinaryOutput {
    Sha256 {
        digest: String,
        backend_used: BackendUsed,
    },
    CountLines {
        lines: usize,
        backend_used: BackendUsed,
    },
    FindPattern {
        hits: Vec<usize>,
        count: usize,
        backend_used: BackendUsed,
    },
    Base64Encode {
        encoded: String,
        backend_used: BackendUsed,
    },
    Base64Decode {
        decoded: Vec<u8>,
        backend_used: BackendUsed,
    },
    HexEncode {
        encoded: String,
        backend_used: BackendUsed,
    },
    HexDecode {
        decoded: Vec<u8>,
        backend_used: BackendUsed,
    },
}

/// Máximo de bytes para un patrón de búsqueda individual.
const MAX_PATTERN_BYTES: usize = 64 * 1024;

/// Ejecuta el motor BINARY validando NOSHELL y el tope de RAM (entrada + salida).
pub fn compute_binary(input: &BinaryInput) -> ComputeResult<BinaryOutput> {
    validate_op(ComputeOp::Binary)?;

    let out_est = match input.op {
        BinarySubOp::Base64Encode => input.data.len().div_ceil(3).saturating_mul(4),
        BinarySubOp::HexEncode => input.data.len().saturating_mul(2),
        BinarySubOp::Base64Decode => input.data.len().saturating_mul(3) / 4,
        BinarySubOp::HexDecode => input.data.len() / 2,
        BinarySubOp::Sha256 | BinarySubOp::CountLines | BinarySubOp::FindPattern => 0,
    };
    check_ram(input.data.len().saturating_add(out_est))?;

    if let Some(p) = &input.pattern {
        check_ram(p.len())?;
        if p.len() > MAX_PATTERN_BYTES {
            return Err(ComputeError::Invalid("patrón excede 64 KiB".to_string()));
        }
    }

    let backend_used = BackendUsed::CpuAvx2;

    match input.op {
        BinarySubOp::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(&input.data);
            let digest = hasher.finalize();
            Ok(BinaryOutput::Sha256 {
                digest: hex::encode(digest),
                backend_used,
            })
        }
        BinarySubOp::CountLines => Ok(BinaryOutput::CountLines {
            lines: nex0_kernels::count_newlines(&input.data),
            backend_used,
        }),
        BinarySubOp::FindPattern => {
            let pattern = input.pattern.as_deref().ok_or_else(|| {
                ComputeError::Invalid("pattern requerido para FindPattern".to_string())
            })?;
            let pat_bytes = pattern.as_bytes();
            if pat_bytes.is_empty() {
                return Ok(BinaryOutput::FindPattern {
                    hits: vec![],
                    count: 0,
                    backend_used,
                });
            }
            let max_hits = if input.max_hits == 0 {
                1000
            } else {
                input.max_hits
            };
            let hits = nex0_kernels::find_substring_all(&input.data, pat_bytes, max_hits);
            Ok(BinaryOutput::FindPattern {
                count: hits.len(),
                hits,
                backend_used,
            })
        }
        BinarySubOp::Base64Encode => Ok(BinaryOutput::Base64Encode {
            encoded: general_purpose::STANDARD.encode(&input.data),
            backend_used,
        }),
        BinarySubOp::Base64Decode => {
            let decoded = general_purpose::STANDARD
                .decode(&input.data)
                .map_err(|e| ComputeError::Invalid(format!("base64 decode fallo: {e}")))?;
            Ok(BinaryOutput::Base64Decode {
                decoded,
                backend_used,
            })
        }
        BinarySubOp::HexEncode => Ok(BinaryOutput::HexEncode {
            encoded: hex::encode(&input.data),
            backend_used,
        }),
        BinarySubOp::HexDecode => {
            let decoded = hex::decode(&input.data)
                .map_err(|e| ComputeError::Invalid(format!("hex decode fallo: {e}")))?;
            Ok(BinaryOutput::HexDecode {
                decoded,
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
    fn binary_sha256_known_vector() {
        let out = require_ok(compute_binary(&BinaryInput {
            op: BinarySubOp::Sha256,
            data: b"".to_vec(),
            pattern: None,
            max_hits: 1000,
        }));
        match out {
            BinaryOutput::Sha256 { digest, .. } => {
                assert_eq!(
                    digest,
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                );
            }
            other => unreachable!("esperaba Sha256, obtuvo {other:?}"),
        }
    }

    #[test]
    fn binary_deserializes_base64_string() {
        let json = serde_json::json!({
            "op": "count_lines",
            "data": general_purpose::STANDARD.encode(b"a\nb\nc\n")
        });
        let inp: BinaryInput = match serde_json::from_value(json) {
            Ok(v) => v,
            Err(e) => unreachable!("fallo parse base64: {e}"),
        };
        let out = require_ok(compute_binary(&inp));
        match out {
            BinaryOutput::CountLines { lines, .. } => assert_eq!(lines, 3),
            other => unreachable!("{other:?}"),
        }
    }

    #[test]
    fn binary_find_pattern_avx2() {
        let data = b"abc X def X ghi X";
        let out = require_ok(compute_binary(&BinaryInput {
            op: BinarySubOp::FindPattern,
            data: data.to_vec(),
            pattern: Some("X".to_string()),
            max_hits: 1000,
        }));
        match out {
            BinaryOutput::FindPattern { hits, count, .. } => {
                assert_eq!(count, 3);
                assert_eq!(hits, vec![4, 10, 16]);
            }
            other => unreachable!("{other:?}"),
        }
    }

    #[test]
    fn binary_hex_encode_ram_check_includes_output() {
        // 70 MiB input + 140 MiB hex output = 210 MiB > 128 MiB -> debe rechazarse.
        let data = vec![0u8; 70 * 1024 * 1024];
        let err = match compute_binary(&BinaryInput {
            op: BinarySubOp::HexEncode,
            data,
            pattern: None,
            max_hits: 0,
        }) {
            Err(e) => e,
            Ok(_) => unreachable!("esperaba E_COMPUTE_RAM_LIMIT"),
        };
        assert_eq!(err.code(), "E_COMPUTE_RAM_LIMIT");
    }
}
