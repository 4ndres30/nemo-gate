#![forbid(unsafe_code)]
#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Corredor multiplataforma (Windows/Linux) de gates de `nemo-gate` v3.
//! Reemplaza `scripts/gate.sh` sin depender de Bash ni Python.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("gate-fast");
    let root = match find_workspace_root() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[xtask][ERR] {e}");
            return ExitCode::from(1);
        }
    };
    let res = match cmd {
        "check-map" => check_map_coverage(&root),
        "gate-fast" => run_gate_fast(&root),
        "gate-full" => run_gate_full(&root),
        "build-release" => run_build_release(&root),
        "help" | "--help" | "-h" => {
            println!("Uso: cargo xtask <check-map|gate-fast|gate-full|build-release>");
            Ok(())
        }
        other => Err(format!("subcomando desconocido: '{other}'")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[xtask][ERR] {e}");
            ExitCode::from(1)
        }
    }
}

fn find_workspace_root() -> Result<PathBuf, String> {
    let mut cur = env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    loop {
        if cur.join("Cargo.toml").is_file() && cur.join("crates").is_dir() {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err("no se encontro raiz del workspace (Cargo.toml + crates/)".into());
        }
    }
}

fn collect_rs_files(dir: &Path, root: &Path, out: &mut BTreeSet<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("entry: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.eq_ignore_ascii_case("target") || name.eq_ignore_ascii_case(".git") {
                continue;
            }
            collect_rs_files(&path, root, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| format!("strip_prefix {}", path.display()))?;
            let norm = rel.to_string_lossy().replace('\\', "/");
            out.insert(norm);
        }
    }
    Ok(())
}

fn check_map_coverage(root: &Path) -> Result<(), String> {
    let map_path = root.join(".nemo").join("MAP.sil");
    let content = fs::read_to_string(&map_path)
        .map_err(|e| format!("no se pudo leer {}: {e}", map_path.display()))?;
    let mut rs_files = BTreeSet::new();
    collect_rs_files(&root.join("crates"), root, &mut rs_files)?;
    let missing: Vec<&String> = rs_files
        .iter()
        .filter(|rel| !content.contains(rel.as_str()))
        .collect();
    if !missing.is_empty() {
        let joined: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
        return Err(format!(
            "MAP.sil desactualizado, faltan {} archivo(s) .rs: {}",
            missing.len(),
            joined.join(", ")
        ));
    }
    println!("[xtask][OK] MAP.sil cobertura 1:1 ({} archivos .rs)", rs_files.len());
    Ok(())
}

fn run_step(root: &Path, bin: &str, args: &[&str], label: &str) -> Result<(), String> {
    println!("[xtask] -> {label}");
    let status = Command::new(bin)
        .args(args)
        .current_dir(root)
        .env("CARGO_BUILD_JOBS", "2")
        .status()
        .map_err(|e| format!("no se pudo lanzar '{bin}': {e}"))?;
    if !status.success() {
        return Err(format!("{label} fallo con codigo {:?}", status.code()));
    }
    Ok(())
}

fn run_gate_fast(root: &Path) -> Result<(), String> {
    check_map_coverage(root)?;
    run_step(
        root,
        "cargo",
        &["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
        "cargo clippy",
    )?;
    run_step(root, "cargo", &["test", "--workspace"], "cargo test")?;
    println!("[xtask][OK] gate-fast PASS");
    Ok(())
}

fn run_gate_full(root: &Path) -> Result<(), String> {
    run_gate_fast(root)?;
    let gl = Command::new("gitleaks")
        .args(["detect", "--no-git", "--source", "."])
        .current_dir(root)
        .status();
    match gl {
        Ok(st) if st.success() => println!("[xtask][OK] gitleaks 0 leaks"),
        Ok(st) => return Err(format!("gitleaks detecto hallazgos (codigo {:?})", st.code())),
        Err(_) => println!("[xtask][WARN] gitleaks no encontrado en PATH, omitido"),
    }
    println!("[xtask][OK] gate-full PASS");
    Ok(())
}

fn run_build_release(root: &Path) -> Result<(), String> {
    run_step(
        root,
        "cargo",
        &["build", "--release", "-p", "nemo-gate"],
        "cargo build --release -p nemo-gate",
    )?;
    let bin_name = if cfg!(windows) { "nemo-gate.exe" } else { "nemo-gate" };
    let bin_path = root.join("target").join("release").join(bin_name);
    let meta = fs::metadata(&bin_path)
        .map_err(|e| format!("no se encontro binario release {}: {e}", bin_path.display()))?;
    println!(
        "[xtask][OK] {} ({} bytes)",
        bin_path.display(),
        meta.len()
    );
    Ok(())
}
