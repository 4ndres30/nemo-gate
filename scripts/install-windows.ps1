<#
.SYNOPSIS
    Instalador nativo idempotente de nemo-gate v3 para Windows 11 (MSVC).
.DESCRIPTION
    Compila nemo-gate.exe en release con CARGO_BUILD_JOBS=2, instala en
    %LOCALAPPDATA%\nemo-gate con swap .old.<pid>, genera policy.yaml y .env
    con DACL NTFS owner-only, y registra la tarea programada NemoGateDaemon.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$InstallDir = "",
    [string]$WorkspaceRoot = "C:/Proyectos",
    [string]$BindAddr = "127.0.0.1:8788",
    [ValidateSet("dev_workstation", "silicio_server")]
    [string]$McpProfile = "dev_workstation",
    [switch]$SkipBuild,
    [switch]$SkipTask
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $scriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $PSScriptRoot
    } elseif ($MyInvocation.MyCommand.Path) {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    } else {
        Join-Path (Get-Location).Path "scripts"
    }
    $RepoRoot = (Resolve-Path (Join-Path $scriptDir "..")).Path
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "nemo-gate"
}

function Write-Step([string]$Msg) {
    Write-Host "[nemo-gate][win] $Msg" -ForegroundColor Cyan
}

function Set-OwnerOnlyAcl([string]$Path) {
    $user = "$($env:USERDOMAIN)\$($env:USERNAME)"
    & icacls $Path /inheritance:r /grant:r "${user}:(F)" "SYSTEM:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls fallo aplicando DACL owner-only en $Path"
    }
}

function New-RandomHexToken([int]$Bytes = 32) {
    $buf = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($buf)
    } finally {
        $rng.Dispose()
    }
    return ($buf | ForEach-Object { $_.ToString("x2") }) -join ""
}

# 1. Preflight de binarios requeridos
foreach ($tool in @("cargo", "git")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Herramienta obligatoria no encontrada en PATH: $tool"
    }
}
foreach ($opt in @("opencode", "cloudflared")) {
    if (-not (Get-Command $opt -ErrorAction SilentlyContinue)) {
        Write-Warning "Herramienta opcional no encontrada en PATH: $opt"
    }
}

# 2. Compilacion release acotada a 2 jobs (protege hosts de 8 GiB RAM)
$builtExe = Join-Path $RepoRoot "target\release\nemo-gate.exe"
if (-not $SkipBuild) {
    Write-Step "Compilando nemo-gate.exe (--release, CARGO_BUILD_JOBS=2)..."
    $env:CARGO_BUILD_JOBS = "2"
    Push-Location $RepoRoot
    try {
        & cargo build --release -p nemo-gate
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release -p nemo-gate fallo (exit=$LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
}
if (-not (Test-Path $builtExe)) {
    throw "No se encontro binario compilado en $builtExe"
}

# 3. Estructura de directorios en %LOCALAPPDATA%\nemo-gate
$binDir = Join-Path $InstallDir "bin"
$logDir = Join-Path $InstallDir "logs"
New-Item -ItemType Directory -Force -Path $InstallDir, $binDir, $logDir | Out-Null

# 4. Instalacion atomica con swap .old.<pid> (Windows no permite sobrescribir .exe en uso)
$dstExe = Join-Path $binDir "nemo-gate.exe"
$tmpExe = Join-Path $binDir ("nemo-gate.exe.tmp." + $PID)
Copy-Item -Force -Path $builtExe -Destination $tmpExe
if (Test-Path $dstExe) {
    $oldExe = Join-Path $binDir ("nemo-gate.exe.old." + $PID)
    if (Test-Path $oldExe) { Remove-Item -Force $oldExe -ErrorAction SilentlyContinue }
    Move-Item -Force -Path $dstExe -Destination $oldExe
}
Move-Item -Force -Path $tmpExe -Destination $dstExe
Write-Step "Binario instalado en $dstExe"

# 5. Generar policy.yaml inicial si no existe (rutas normalizadas con '/')
$policyPath = Join-Path $InstallDir "policy.yaml"
if (-not (Test-Path $policyPath)) {
    $normWs = $WorkspaceRoot.Replace("\", "/").TrimEnd("/")
    $normRepo = $RepoRoot.Replace("\", "/").TrimEnd("/")
    $policyYaml = @"
version: 1
workspace_root: "$normWs"
allowed_repos:
  - name: "4ndres30/nemo-gate"
    auto_merge: false
    local_path: "$normRepo"
    read_only: false
    status: "ACTIVE"
    human_gate_paths: []
    mutually_exclusive_domains: []
    allowed_env: []
auto_merge_limits:
  max_lines: 1500
  max_files: 40
  allowed_branch_prefixes:
    - "feat/"
    - "fix/"
    - "chore/"
forbidden_paths:
  - ".env"
  - ".env.*"
  - ".github/workflows/**"
  - "**/*.pem"
  - "**/*.key"
  - ".git/hooks/**"
  - ".git/config"
  - "policy.yaml"
"@
    Set-Content -Path $policyPath -Value $policyYaml -Encoding UTF8
    Set-OwnerOnlyAcl $policyPath
    Write-Step "policy.yaml creado con DACL owner-only en $policyPath"
} else {
    Write-Step "policy.yaml existente preservado en $policyPath"
}

# 6. Generar .env inicial con token criptografico y DACL owner-only
$envPath = Join-Path $InstallDir ".env"
if (-not (Test-Path $envPath)) {
    $token = New-RandomHexToken 32
    $envBody = @"
NEMO_GATE_TOKEN=$token
NEMO_MCP_PROFILE=$McpProfile
NEMO_GATE_BIND=$BindAddr
CARGO_BUILD_JOBS=2
"@
    Set-Content -Path $envPath -Value $envBody -Encoding ASCII
    Set-OwnerOnlyAcl $envPath
    Write-Step ".env generado con token aleatorio y DACL owner-only en $envPath"
} else {
    Set-OwnerOnlyAcl $envPath
    Write-Step ".env existente preservado y endurecido en $envPath"
}

# 7. Lanzador PowerShell sin ventana que carga .env y ejecuta nemo-gate.exe
$runnerPath = Join-Path $InstallDir "run-nemo-gate.ps1"
$runnerBody = @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = "Stop"
`$root = "$InstallDir"
`$envFile = Join-Path `$root ".env"
if (Test-Path `$envFile) {
    foreach (`$line in Get-Content `$envFile) {
        `$trimmed = `$line.Trim()
        if ([string]::IsNullOrWhiteSpace(`$trimmed) -or `$trimmed.StartsWith("#")) { continue }
        `$idx = `$trimmed.IndexOf("=")
        if (`$idx -gt 0) {
            `$k = `$trimmed.Substring(0, `$idx).Trim()
            `$v = `$trimmed.Substring(`$idx + 1).Trim()
            [Environment]::SetEnvironmentVariable(`$k, `$v, "Process")
        }
    }
}
`$bind = [Environment]::GetEnvironmentVariable("NEMO_GATE_BIND", "Process")
if ([string]::IsNullOrWhiteSpace(`$bind)) { `$bind = "$BindAddr" }
Set-Location `$root
`$logFile = Join-Path `$root "logs\nemo-gate.log"
& (Join-Path `$root "bin\nemo-gate.exe") "--http" `$bind 2>> `$logFile
"@
Set-Content -Path $runnerPath -Value $runnerBody -Encoding UTF8

# 8. Registrar Scheduled Task de usuario (sin requerir elevacion admin)
if (-not $SkipTask) {
    $taskName = "NemoGateDaemon"
    $pwshBin = if (Get-Command pwsh -ErrorAction SilentlyContinue) { "pwsh.exe" } else { "powershell.exe" }
    $action = New-ScheduledTaskAction `
        -Execute $pwshBin `
        -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$runnerPath`"" `
        -WorkingDirectory $InstallDir
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask `
        -TaskName $taskName `
        -Action $action `
        -Trigger $trigger `
        -Settings $settings `
        -Description "Nemo Gate v3 MCP daemon (Windows native)" `
        -Force | Out-Null
    Write-Step "Tarea programada '$taskName' registrada (inicio automatico de sesion)."
}

Write-Host ""
Write-Host "Instalacion completa." -ForegroundColor Green
Write-Host "  Arrancar ahora : Start-ScheduledTask -TaskName NemoGateDaemon"
Write-Host "  Verificar salud: Invoke-RestMethod http://$BindAddr/health"
Write-Host "  Tunel HTTPS    : .\scripts\start-windows-tunnel.ps1"
