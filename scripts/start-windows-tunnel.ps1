<#
.SYNOPSIS
    Arranca el tunel independiente de cloudflared para el nodo Windows de nemo-gate v3.
.DESCRIPTION
    Verifica que nemo-gate responda localmente en /health y expone un tunel HTTPS
    soberano via cloudflared (nombrado con -TunnelName o rapido/efimero por defecto).
#>
[CmdletBinding()]
param(
    [string]$BindAddr = "127.0.0.1:8788",
    [string]$TunnelName = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
    throw "cloudflared no encontrado en PATH. Instalalo con: winget install Cloudflare.cloudflared"
}

$healthUrl = "http://$BindAddr/health"
try {
    $resp = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 3
    Write-Host "[nemo-gate][tunnel] Salud local OK en $healthUrl ($resp)" -ForegroundColor Green
} catch {
    throw "nemo-gate no responde en $healthUrl. Inicia primero el daemon (Start-ScheduledTask -TaskName NemoGateDaemon)."
}

if ([string]::IsNullOrWhiteSpace($TunnelName)) {
    Write-Host "[nemo-gate][tunnel] Iniciando tunel rapido HTTPS hacia http://$BindAddr ..." -ForegroundColor Cyan
    & cloudflared tunnel --url "http://$BindAddr" --no-autoupdate
} else {
    Write-Host "[nemo-gate][tunnel] Iniciando tunel nombrado '$TunnelName' hacia http://$BindAddr ..." -ForegroundColor Cyan
    & cloudflared tunnel run $TunnelName
}
