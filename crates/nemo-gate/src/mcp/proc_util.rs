#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Ejecutor de subprocesos con captura acotada en RAM (`RingBuffer`),
//! semaforo global de procesos pesados (`heavy_proc_sem = 2`), timeout duro
//! y redaccion obligatoria via `nemo_core::redact`.

use nemo_core::error::GateError;
use nemo_core::redact::redact_text;
use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Semaphore;

pub const DEFAULT_STDOUT_CAP: usize = 128 * 1024;
pub const DEFAULT_STDERR_CAP: usize = 64 * 1024;
pub const MCP_PROJECTION_MAX: usize = 16 * 1024;
pub const HEAVY_PROC_MAX: usize = 2;

static HEAVY_PROC_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();

/// Semaforo global compartido (maximo 2 procesos pesados simultaneos en LENOVO 80SX 2C/4T).
pub fn heavy_proc_semaphore() -> Arc<Semaphore> {
    Arc::clone(HEAVY_PROC_SEM.get_or_init(|| Arc::new(Semaphore::new(HEAVY_PROC_MAX))))
}

/// Buffer circular de bytes con cota fija de RAM (anti-OOM).
pub struct RingBuffer {
    cap: usize,
    buf: VecDeque<u8>,
    pub dropped_bytes: u64,
    pub total_bytes: u64,
}

impl RingBuffer {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1024);
        Self {
            cap,
            buf: VecDeque::with_capacity(cap.min(64 * 1024)),
            dropped_bytes: 0,
            total_bytes: 0,
        }
    }

    pub fn push_slice(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if data.len() >= self.cap {
            let drop = self.buf.len() + (data.len() - self.cap);
            self.dropped_bytes = self.dropped_bytes.saturating_add(drop as u64);
            self.buf.clear();
            self.buf.extend(&data[data.len() - self.cap..]);
            return;
        }
        let overflow = (self.buf.len() + data.len()).saturating_sub(self.cap);
        if overflow > 0 {
            self.buf.drain(..overflow);
            self.dropped_bytes = self.dropped_bytes.saturating_add(overflow as u64);
        }
        self.buf.extend(data);
    }

    pub fn truncated(&self) -> bool {
        self.dropped_bytes > 0
    }

    pub fn into_redacted_string(self) -> String {
        let bytes: Vec<u8> = self.buf.into_iter().collect();
        let raw = String::from_utf8_lossy(&bytes);
        redact_text(&raw).into_owned()
    }
}

/// Proyecta una salida acotada a `max_bytes` (cabecera 3 KiB + lineas de error + cola 8 KiB).
pub fn project_mcp_output(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let head_budget = (3 * 1024).min(max_bytes / 4);
    let tail_budget = (8 * 1024).min(max_bytes / 2);

    let mut head_end = head_budget.min(text.len());
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = text.len().saturating_sub(tail_budget);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }

    let mut diag = String::new();
    let diag_budget = max_bytes.saturating_sub(head_budget + tail_budget + 128);
    if head_end < tail_start && diag_budget > 128 {
        for line in text[head_end..tail_start].lines() {
            let is_diag = line.contains("error[")
                || line.contains("error:")
                || line.contains("FAILED")
                || line.contains("ERR_")
                || line.contains("E_");
            if is_diag && diag.len() + line.len() < diag_budget {
                diag.push_str(line);
                diag.push('\n');
            }
        }
    }

    let mut out = String::with_capacity(max_bytes);
    out.push_str(&text[..head_end]);
    out.push_str("\n...[TRUNCATED]...\n");
    if !diag.is_empty() {
        out.push_str(&diag);
        out.push_str("...[TAIL]...\n");
    }
    out.push_str(&text[tail_start..]);
    (out, true)
}

#[derive(Debug, Clone)]
pub struct BoundedOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    #[allow(dead_code)]
    pub dropped_bytes: u64,
}

async fn drain_stream<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> RingBuffer {
    let mut rb = RingBuffer::new(cap);
    let mut chunk = [0u8; 8192];
    while let Ok(n) = reader.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        rb.push_slice(&chunk[..n]);
    }
    rb
}

/// Ejecuta un `Command` con `stdout`/`stderr` drenados en `RingBuffer`, redaccion y timeout duro.
pub async fn run_bounded(
    cmd: Command,
    timeout: Duration,
    stdout_cap: usize,
    stderr_cap: usize,
    use_heavy_sem: bool,
) -> Result<BoundedOutput, GateError> {
    run_bounded_with_stdin(cmd, None, timeout, stdout_cap, stderr_cap, use_heavy_sem).await
}

/// Ejecuta un `Command` con opcional `stdin_payload`, drenaje `RingBuffer` y redaccion.
pub async fn run_bounded_with_stdin(
    mut cmd: Command,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
    stdout_cap: usize,
    stderr_cap: usize,
    use_heavy_sem: bool,
) -> Result<BoundedOutput, GateError> {
    let _permit = if use_heavy_sem {
        Some(
            heavy_proc_semaphore()
                .acquire_owned()
                .await
                .map_err(|_| GateError::ConcurrencyCap("heavy_proc_sem cerrado".into()))?,
        )
    } else {
        None
    };

    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| GateError::GitExec(format!("no se pudo iniciar subproceso: {e}")))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(r) => drain_stream(r, stdout_cap).await,
            None => RingBuffer::new(stdout_cap),
        }
    });
    let err_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(r) => drain_stream(r, stderr_cap).await,
            None => RingBuffer::new(stderr_cap),
        }
    });

    if let Some(payload) = stdin_payload {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(payload)
                .await
                .map_err(|e| GateError::GitExec(format!("error escribiendo stdin: {e}")))?;
        }
    }

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(GateError::GitExec(format!("error esperando subproceso: {e}")));
        }
        Err(_) => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
            return Err(GateError::OcJobTimeout(format!(
                "subproceso excedio timeout de {}s",
                timeout.as_secs()
            )));
        }
    };

    let rb_out = out_task.await.unwrap_or_else(|_| RingBuffer::new(stdout_cap));
    let rb_err = err_task.await.unwrap_or_else(|_| RingBuffer::new(stderr_cap));
    let dropped_bytes = rb_out.dropped_bytes.saturating_add(rb_err.dropped_bytes);
    let truncated_rb = rb_out.truncated() || rb_err.truncated();

    let raw_out = rb_out.into_redacted_string();
    let raw_err = rb_err.into_redacted_string();
    let (stdout, t1) = project_mcp_output(&raw_out, MCP_PROJECTION_MAX);
    let (stderr, t2) = project_mcp_output(&raw_err, MCP_PROJECTION_MAX);

    Ok(BoundedOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        truncated: truncated_rb || t1 || t2,
        dropped_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_bounds_memory_on_large_stream() {
        let mut rb = RingBuffer::new(4096);
        let chunk = vec![b'A'; 65536];
        for _ in 0..64 {
            rb.push_slice(&chunk);
        }
        assert!(rb.truncated());
        assert_eq!(rb.total_bytes, 64 * 65536);
        let s = rb.into_redacted_string();
        assert_eq!(s.len(), 4096);
    }

    #[test]
    fn project_mcp_output_preserves_head_errors_and_tail() {
        let mut big = "HEADER\n".repeat(600);
        big.push_str("error[E0308]: mismatched types\n");
        big.push_str(&"MIDDLE\n".repeat(4000));
        big.push_str("FINAL_TAIL_MARKER\n");
        let (proj, truncated) = project_mcp_output(&big, 16 * 1024);
        assert!(truncated);
        assert!(proj.contains("HEADER"));
        assert!(proj.contains("error[E0308]: mismatched types"));
        assert!(proj.contains("FINAL_TAIL_MARKER"));
    }
}
