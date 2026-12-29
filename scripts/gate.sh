#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MODE="fast"
RUN_RELEASE=0
GATE_SOFT_LOC_LIMIT="${GATE_SOFT_LOC_LIMIT:-800}"

for arg in "$@"; do
  case "$arg" in
    --fast) MODE="fast" ;;
    --full) MODE="full" ;;
    --release) RUN_RELEASE=1 ;;
    *)
      echo "[GATE] Argumento desconocido: $arg (usa --fast | --full | --release)" >&2
      exit 2
      ;;
  esac
done

echo "[GATE] repo=nemo-gate mode=$MODE release=$RUN_RELEASE"

# 1. Integridad 1-a-1 de .nemo/MAP.sil (bloqueante, exit 10)
if [[ ! -f ".nemo/MAP.sil" ]]; then
  echo "[GATE][ERR] Falta .nemo/MAP.sil" >&2
  exit 10
fi

REAL_RS="$(find crates -type f -path 'crates/*/src/*.rs' | sort)"
MAP_RS="$(awk -F'|' '
  $1 ~ /^[[:space:]]*crates\/.*\/src\/.*\.rs[[:space:]]*$/ {
    p=$1; gsub(/^[[:space:]]+|[[:space:]]+$/, "", p); print p
  }
  $1 == "F" && $2 ~ /^crates\/.*\/src\/.*\.rs$/ {
    print $2
  }
' .nemo/MAP.sil | sort -u)"

MISSING_IN_MAP="$(comm -23 <(printf '%s\n' "$REAL_RS") <(printf '%s\n' "$MAP_RS") | sed '/^$/d')"
PHANTOM_IN_MAP="$(comm -13 <(printf '%s\n' "$REAL_RS") <(printf '%s\n' "$MAP_RS") | sed '/^$/d')"

if [[ -n "$MISSING_IN_MAP" ]]; then
  echo "[GATE][ERR] Archivos .rs ausentes en .nemo/MAP.sil:" >&2
  printf '  - %s\n' $MISSING_IN_MAP >&2
  exit 10
fi

if [[ -n "$PHANTOM_IN_MAP" ]]; then
  echo "[GATE][ERR] Rutas fantasma en .nemo/MAP.sil:" >&2
  printf '  - %s\n' $PHANTOM_IN_MAP >&2
  exit 10
fi
echo "[GATE][OK] MAP.sil cobertura 1:1 ($(printf '%s\n' "$REAL_RS" | wc -l) archivos .rs)"

# 2. Invariantes de seguridad e higiene (bloqueante en --full, exit 11)
if [[ "$MODE" == "full" ]]; then
  FORBIDDEN_TRACKED="$(git ls-files | grep -E '(^\.env($|\.)|^\.github/workflows/|\.(pem|key|py|pyc)$)' || true)"
  if [[ -n "$FORBIDDEN_TRACKED" ]]; then
    echo "[GATE][ERR] Archivos prohibidos trackeados en Git:" >&2
    printf '%s\n' "$FORBIDDEN_TRACKED" >&2
    exit 11
  fi

  SHELL_CALLS="$(awk '
    FNR==1 { in_test=0 }
    /#\[cfg\(test\)\]/ { in_test=1 }
    !in_test && /Command::new\("(sh|bash)"\)/ { printf "%s:%d:%s\n", FILENAME, FNR, $0 }
  ' $(find crates -type f -path 'crates/*/src/*.rs') || true)"
  if [[ -n "$SHELL_CALLS" ]]; then
    echo "[GATE][ERR] Violacion no_shell=true en produccion:" >&2
    printf '%s\n' "$SHELL_CALLS" >&2
    exit 11
  fi

  if command -v gitleaks >/dev/null 2>&1; then
    if ! gitleaks detect --no-git --source . --no-banner --redact >/dev/null 2>&1; then
      echo "[GATE][ERR] gitleaks detecto posibles secretos en el working tree" >&2
      exit 12
    fi
    echo "[GATE][OK] gitleaks limpio (0 fugas)"
  else
    echo "[GATE][INFO] gitleaks no instalado en PATH; omitido"
  fi
  echo "[GATE][OK] Invariantes de seguridad (no_shell, cero secretos/python)"
fi

# 3. Clippy estricto (bloqueante, exit 20)
if ! cargo clippy --workspace --all-targets -- -D warnings; then
  echo "[GATE][ERR] cargo clippy fallo" >&2
  exit 20
fi
echo "[GATE][OK] cargo clippy limpio"

# 4. Tests completos (bloqueante, exit 30)
if ! cargo test --workspace; then
  echo "[GATE][ERR] cargo test fallo" >&2
  exit 30
fi
echo "[GATE][OK] cargo test verde"

# 5. Senales informativas de complejidad (NUNCA bloqueantes)
while IFS= read -r rs_file; do
  [[ -z "$rs_file" ]] && continue
  prod_loc="$(awk '
    /#\[cfg\(test\)\]/ { exit }
    /^[[:space:]]*$/ { next }
    /^[[:space:]]*\/\// { next }
    { c++ }
    END { print c+0 }
  ' "$rs_file")"
  if (( prod_loc > GATE_SOFT_LOC_LIMIT )); then
    if ! grep -q '^//! @cohesion:' "$rs_file"; then
      echo "[GATE][INFO] COMPLEXITY_SIGNAL $rs_file prod_loc=$prod_loc (>$GATE_SOFT_LOC_LIMIT): evaluar extraccion por dominio o documentar //! @cohesion:"
    fi
  fi
done <<< "$REAL_RS"

# 6. Build release opcional (bloqueante si --release, exit 40)
if (( RUN_RELEASE == 1 )); then
  if ! cargo build --workspace --release; then
    echo "[GATE][ERR] build_silicon (--release) fallo" >&2
    exit 40
  fi
  if [[ -f "target/release/nemo-gate" ]]; then
    BIN_BYTES="$(stat -c '%s' target/release/nemo-gate)"
    echo "[GATE][OK] build_silicon bin_bytes=$BIN_BYTES lto=thin target-cpu=native"
  fi
fi

echo "[GATE] VERDE."
