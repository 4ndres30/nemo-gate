#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Auditoria WAL append-only (`audit.jsonl`) con cadena de hashes SHA-256,
//! permisos 0600, proteccion anti-symlink y rotacion por tamano (10 MiB, 5 archivos).

use crate::error::GateError;
use crate::redact::redact_text;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_MAX_FILES: usize = 5;

static SHARED_HOST_LOGGER: OnceLock<Option<AuditLogger>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts_unix: u64,
    pub seq: u64,
    pub actor: String,
    pub layer: u8,
    pub tool: String,
    pub action: String,
    pub scope: String,
    pub keys_affected: Vec<String>,
    pub decision: String,
    pub deny_reason: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone)]
pub struct AuditInput {
    pub actor: String,
    pub layer: u8,
    pub tool: String,
    pub action: String,
    pub scope: String,
    pub keys_affected: Vec<String>,
    pub decision: String,
    pub deny_reason: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
}

struct AuditInner {
    seq: u64,
    prev_hash: String,
}

pub struct AuditLogger {
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
    inner: Mutex<AuditInner>,
}

fn open_read_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc_o_nofollow());
    }
    opts.open(path)
}

fn load_tail_state(path: &Path) -> (u64, String) {
    let Ok(file) = open_read_nofollow(path) else {
        return (0, "GENESIS".to_string());
    };
    let reader = BufReader::new(file);
    let mut last_line = String::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            last_line.clear();
            last_line.push_str(trimmed);
        }
    }
    if last_line.is_empty() {
        return (0, "GENESIS".to_string());
    }
    match serde_json::from_str::<AuditEvent>(&last_line) {
        Ok(ev) if !ev.entry_hash.is_empty() => (ev.seq, ev.entry_hash),
        _ => (0, "GENESIS".to_string()),
    }
}

impl AuditLogger {
    pub fn new(path: PathBuf, max_bytes: u64, max_files: usize) -> Self {
        let (seq, prev_hash) = load_tail_state(&path);
        Self {
            path,
            max_bytes: max_bytes.max(1024),
            max_files: max_files.max(1),
            inner: Mutex::new(AuditInner { seq, prev_hash }),
        }
    }

    pub fn default_host_logger() -> Option<Self> {
        let home = std::env::var("HOME").ok()?;
        let path = PathBuf::from(home).join(".local/share/nemo-gate/audit.jsonl");
        Some(Self::new(path, DEFAULT_MAX_BYTES, DEFAULT_MAX_FILES))
    }

    /// Singleton global por proceso para preservar la cadena SHA-256 sin relecturas por evento.
    pub fn shared_host_logger() -> Option<&'static Self> {
        SHARED_HOST_LOGGER
            .get_or_init(Self::default_host_logger)
            .as_ref()
    }

    /// Verifica integridad criptografica de la cadena SHA-256 en un archivo `audit.jsonl`.
    pub fn verify_chain(path: &Path) -> Result<u64, GateError> {
        let file = open_read_nofollow(path)
            .map_err(|e| GateError::PolicyDenied(format!("no se pudo abrir audit.jsonl: {e}")))?;
        let reader = BufReader::new(file);
        let mut count: u64 = 0;
        let mut expected_seq: Option<u64> = None;
        let mut expected_prev: Option<String> = None;

        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|e| {
                GateError::GitExec(format!("error leyendo linea {} de audit.jsonl: {e}", idx + 1))
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut ev: AuditEvent = serde_json::from_str(trimmed).map_err(|e| {
                GateError::PolicyDenied(format!(
                    "linea {} de audit.jsonl corrupta: {e}",
                    idx + 1
                ))
            })?;
            if let Some(exp_s) = expected_seq {
                if ev.seq != exp_s {
                    return Err(GateError::PolicyDenied(format!(
                        "salto de secuencia WAL en linea {}: esperado {exp_s}, actual {}",
                        idx + 1,
                        ev.seq
                    )));
                }
            } else if ev.seq == 1 && ev.prev_hash != "GENESIS" {
                return Err(GateError::PolicyDenied(
                    "primer evento WAL (seq=1) debe tener prev_hash=GENESIS".into(),
                ));
            }
            if let Some(ref exp_p) = expected_prev {
                if &ev.prev_hash != exp_p {
                    return Err(GateError::PolicyDenied(format!(
                        "cadena SHA-256 rota en linea {}: prev_hash mismatch",
                        idx + 1
                    )));
                }
            }
            let claimed_hash = std::mem::take(&mut ev.entry_hash);
            let body = serde_json::to_string(&ev)
                .map_err(|e| GateError::Serialization(format!("error serializando audit: {e}")))?;
            let actual_hash = sha256_hex(body.as_bytes());
            if claimed_hash != actual_hash {
                return Err(GateError::PolicyDenied(format!(
                    "hash manipulado en linea {} de audit.jsonl",
                    idx + 1
                )));
            }
            expected_seq = Some(ev.seq + 1);
            expected_prev = Some(claimed_hash);
            count += 1;
        }
        Ok(count)
    }

    pub fn append(&self, input: AuditInput) -> Result<AuditEvent, GateError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| GateError::GitExec("audit mutex envenenado".into()))?;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| GateError::GitExec(format!("no se pudo crear dir audit: {e}")))?;
            set_mode(parent, 0o700);
        }

        self.reject_symlink(&self.path)?;
        self.rotate_if_needed()?;

        guard.seq += 1;
        let ts_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let deny_reason = input.deny_reason.map(|r| redact_text(&r).into_owned());
        let mut event = AuditEvent {
            ts_unix,
            seq: guard.seq,
            actor: redact_text(&input.actor).into_owned(),
            layer: input.layer,
            tool: input.tool,
            action: input.action,
            scope: redact_text(&input.scope).into_owned(),
            keys_affected: input.keys_affected,
            decision: input.decision,
            deny_reason,
            exit_code: input.exit_code,
            duration_ms: input.duration_ms,
            prev_hash: guard.prev_hash.clone(),
            entry_hash: String::new(),
        };

        let body = serde_json::to_string(&event)
            .map_err(|e| GateError::GitExec(format!("serializacion audit fallo: {e}")))?;
        event.entry_hash = sha256_hex(body.as_bytes());
        let line = serde_json::to_string(&event)
            .map_err(|e| GateError::GitExec(format!("serializacion audit fallo: {e}")))?;

        let mut file = open_append_secure(&self.path)?;
        writeln!(file, "{line}")
            .map_err(|e| GateError::GitExec(format!("error escribiendo audit.jsonl: {e}")))?;
        if event.layer >= 2 {
            let _ = file.sync_data();
        }
        guard.prev_hash = event.entry_hash.clone();
        Ok(event)
    }

    fn reject_symlink(&self, path: &Path) -> Result<(), GateError> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(GateError::PolicyDenied(format!(
                    "audit.jsonl no puede ser symlink: {}",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    fn rotate_if_needed(&self) -> Result<(), GateError> {
        let len = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if len < self.max_bytes {
            return Ok(());
        }
        for idx in (1..self.max_files).rev() {
            let src = rotated_path(&self.path, idx);
            let dst = rotated_path(&self.path, idx + 1);
            if src.exists() {
                let _ = fs::rename(&src, &dst);
                set_mode(&dst, 0o600);
            }
        }
        let first = rotated_path(&self.path, 1);
        let _ = fs::rename(&self.path, &first);
        set_mode(&first, 0o600);
        Ok(())
    }
}

fn rotated_path(base: &Path, idx: usize) -> PathBuf {
    PathBuf::from(format!("{}.{idx}", base.display()))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

fn open_append_secure(path: &Path) -> Result<fs::File, GateError> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc_o_nofollow());
    }
    let f = opts
        .open(path)
        .map_err(|e| GateError::GitExec(format!("no se pudo abrir audit.jsonl: {e}")))?;
    set_mode(path, 0o600);
    Ok(f)
}

#[cfg(target_os = "linux")]
const fn libc_o_nofollow() -> i32 {
    0o400_000
}

#[cfg(all(unix, not(target_os = "linux")))]
const fn libc_o_nofollow() -> i32 {
    0
}

/// SHA-256 FIPS 180-4 puro en Rust (cero dependencias externas).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(add);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector_abc() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn audit_append_chains_hashes_and_rotates_with_0600() {
        let dir = std::env::temp_dir().join(format!("nemo-audit-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::new(path.clone(), 1024, 3);
        let mut last_hash = "GENESIS".to_string();
        for i in 0..8 {
            let ev = logger.append(AuditInput {
                actor: "test".into(),
                layer: 2,
                tool: "cli_ctl".into(),
                action: format!("op_{i}"),
                scope: "4ndres30/nemo-gate".into(),
                keys_affected: vec![],
                decision: "allow".into(),
                deny_reason: None,
                exit_code: Some(0),
                duration_ms: 5,
            });
            assert!(ev.is_ok());
            if let Ok(e) = ev {
                assert_eq!(e.prev_hash, last_hash);
                last_hash = e.entry_hash;
            }
        }
        assert!(rotated_path(&path, 1).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(m) = fs::metadata(&path) {
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_resumes_chain_across_restarts_and_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("nemo-audit-resume-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.jsonl");

        let make_input = |i: usize| AuditInput {
            actor: "test".into(),
            layer: 2,
            tool: "policy_manage".into(),
            action: format!("op_{i}"),
            scope: "4ndres30/nemo-gate".into(),
            keys_affected: vec![],
            decision: "allow".into(),
            deny_reason: None,
            exit_code: Some(0),
            duration_ms: 1,
        };

        {
            let l1 = AuditLogger::new(path.clone(), 1024 * 1024, 3);
            for i in 1..=3 {
                let ev = l1.append(make_input(i));
                assert!(ev.is_ok());
            }
        }
        {
            let l2 = AuditLogger::new(path.clone(), 1024 * 1024, 3);
            let ev4 = l2.append(make_input(4));
            assert!(ev4.is_ok());
            if let Ok(e) = ev4 {
                assert_eq!(e.seq, 4);
                assert_ne!(e.prev_hash, "GENESIS");
            }
            let ev5 = l2.append(make_input(5));
            assert!(ev5.is_ok());
            if let Ok(e) = ev5 {
                assert_eq!(e.seq, 5);
            }
        }
        assert_eq!(AuditLogger::verify_chain(&path).ok(), Some(5));

        // Manipular una linea debe romper verify_chain.
        let raw = fs::read_to_string(&path).unwrap_or_default();
        let tampered = raw.replacen("op_2", "op_X", 1);
        assert!(fs::write(&path, tampered).is_ok());
        assert!(AuditLogger::verify_chain(&path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
