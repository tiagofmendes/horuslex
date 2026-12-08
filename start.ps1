param(
    [string]$EvidenceDir = "",
    [int]$Port = 8080,
    [switch]$Down,
    [switch]$BuildOnly
)

$ErrorActionPreference = "Stop"
$ComposeFile = Join-Path $PSScriptRoot "docker-compose.yml"

if ($Down) {
    Write-Host "=== Encerrando WhatsApp Forensic Web ===" -ForegroundColor Cyan
    docker compose -f $ComposeFile down
    exit $LASTEXITCODE
}

if ($BuildOnly) {
    Write-Host "=== Construindo imagem Docker (wa-viewer-web:latest) ===" -ForegroundColor Cyan
    docker compose -f $ComposeFile build wa-forensic-web
    exit $LASTEXITCODE
}

if (-not [string]::IsNullOrWhiteSpace($EvidenceDir)) {
    if (-not (Test-Path $EvidenceDir)) {
        Write-Warning "O diretorio informado nao foi encontrado localmente: $EvidenceDir"
    } else {
        $EvidenceDir = (Resolve-Path $EvidenceDir).Path
    }
    $env:WA_EVIDENCE_DIR = $EvidenceDir
} else {
    $DefaultEvidence = Join-Path $PSScriptRoot "evidence"
    if (-not (Test-Path $DefaultEvidence)) {
        New-Item -ItemType Directory -Path $DefaultEvidence -Force | Out-Null
    }
    $env:WA_EVIDENCE_DIR = $DefaultEvidence
}

$env:WA_WEB_PORT = "$Port"
Write-Host "=== Subindo WhatsApp Forensic Web (evidencia em :ro) ===" -ForegroundColor Cyan
Write-Host "    Evidencia : $($env:WA_EVIDENCE_DIR)" -ForegroundColor DarkGray
Write-Host "    URL Local : http://127.0.0.1:$Port" -ForegroundColor Green

docker compose -f $ComposeFile up -d --build wa-forensic-web
exit $LASTEXITCODE
