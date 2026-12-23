param(
  [string]$FrontendRepo = "",
  [string]$WazuhDockerDir = ""
)

$ErrorActionPreference = "Stop"

$BackendRepo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$WorkspaceRoot = Split-Path -Parent $BackendRepo
if (-not $FrontendRepo) {
  $FrontendRepo = Join-Path $WorkspaceRoot "seng_491_team02_frontend"
}
if (-not $WazuhDockerDir) {
  $WazuhDockerDir = Join-Path $WorkspaceRoot "wazuh-docker"
}

$PluginDir = Join-Path $FrontendRepo "wazuh-soc-plugin"
$SocAiBackendDir = Join-Path $BackendRepo "soc-ai-backend"
$SingleNodeDir = Join-Path $WazuhDockerDir "single-node"

if (-not (Test-Path $PluginDir)) {
  throw "Frontend eklenti klasoru bulunamadi: $PluginDir (iki repoyu yan yana klonlayin veya -FrontendRepo verin)."
}
if (-not (Test-Path $SocAiBackendDir)) {
  throw "SOC-AI backend klasoru bulunamadi: $SocAiBackendDir"
}

Write-Host "[1/6] Docker kontrol ediliyor..."
docker info --format "{{.ServerVersion}}" | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Docker Desktop calismiyor. Lutfen Docker Desktop'i baslatip tekrar deneyin."
}

$MaxMap = docker run --rm alpine cat /proc/sys/vm/max_map_count
if ([int]$MaxMap -lt 262144) {
  Write-Host "vm.max_map_count=262144 ayarlaniyor..."
  docker run --rm --privileged alpine sysctl -w vm.max_map_count=262144 | Out-Null
}

Write-Host "[2/6] wazuh-docker v5.0.0 hazirlaniyor: $WazuhDockerDir"
if (-not (Test-Path $WazuhDockerDir)) {
  git clone -c core.autocrlf=false --depth 1 --branch v5.0.0 https://github.com/wazuh/wazuh-docker.git $WazuhDockerDir
  if ($LASTEXITCODE -ne 0) { throw "wazuh-docker klonlanamadi." }
}

Write-Host "[3/6] SSL sertifikalari ve kimlik bilgileri uretiliyor..."
$CertTool = Join-Path $SingleNodeDir "wazuh-certs-tool.sh"
if (-not (Test-Path $CertTool)) {
  curl.exe -fsSL -o $CertTool https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-certs-tool-5.0.0.sh
  if ($LASTEXITCODE -ne 0) { throw "wazuh-certs-tool-5.0.0.sh indirilemedi." }
}
Copy-Item -Force (Join-Path $PSScriptRoot "config.yml") (Join-Path $SingleNodeDir "config.yml")

if (-not (Test-Path (Join-Path $SingleNodeDir "config\credentials\indexer.env"))) {
  $UnixWazuhDocker = $WazuhDockerDir -replace '\\', '/'
  docker run --rm -v "${UnixWazuhDocker}:/work" -w /work/single-node ubuntu:24.04 bash -c "set -e; apt-get update -qq && apt-get install -y -qq openssl >/dev/null; sed -i 's/\r$//' config.yml wazuh-certs-tool.sh; chmod +x wazuh-certs-tool.sh ../tools/utils/deployment/certificates-conf.sh ../tools/utils/deployment/credentials-conf.sh; bash ../tools/utils/deployment/certificates-conf.sh --cert --copy --priv; bash ../tools/utils/deployment/credentials-conf.sh"
  if ($LASTEXITCODE -ne 0) { throw "Sertifika veya sifre uretimi basarisiz." }
} else {
  Write-Host "Mevcut sertifika/kimlik bilgileri korundu."
}

Write-Host "[4/6] Wazuh Dashboard eklentisi (socInvestigations) derleniyor..."
$UnixPluginDir = $PluginDir -replace '\\', '/'
docker run --rm -v "${UnixPluginDir}:/plugin" -w /plugin node:22-alpine sh -c "npm install --no-audit --no-fund && node scripts/build.mjs"
if ($LASTEXITCODE -ne 0) { throw "Eklenti derlemesi basarisiz." }

Write-Host "[5/6] docker-compose.override.yml yaziliyor ve yigin baslatiliyor..."
$PluginBuildUnix = (Join-Path $PluginDir "build\opensearch-dashboards\socInvestigations") -replace '\\', '/'
$BackendUnix = $SocAiBackendDir -replace '\\', '/'
$OverrideContent = @"
services:
  wazuh.indexer:
    environment:
      - OPENSEARCH_JAVA_OPTS=-Xms`${INDEXER_HEAP_SIZE:-4g} -Xmx`${INDEXER_HEAP_SIZE:-4g}

  wazuh.dashboard:
    environment:
      - SOC_AI_BACKEND_URL=http://soc-ai-backend:8000
    volumes:
      - ${PluginBuildUnix}:/usr/share/wazuh-dashboard/plugins/socInvestigations:ro

  soc-ai-backend:
    build:
      context: ${BackendUnix}
    container_name: single-node-soc-ai-backend
    restart: unless-stopped
    depends_on:
      wazuh.indexer:
        condition: service_healthy
    ports:
      - "8000:8000"
    secrets:
      - source: indexer_credentials
        target: wazuh-credentials
    env_file:
      - path: ${BackendUnix}/.env
        required: false
    environment:
      - WAZUH_INDEXER_URL=https://wazuh.indexer:9200
      - WAZUH_INDEXER_USER=admin
      - WAZUH_INDEXER_VERIFY_SSL=false
"@
Set-Content -Path (Join-Path $SingleNodeDir "docker-compose.override.yml") -Value $OverrideContent -Encoding UTF8

if (-not (Test-Path (Join-Path $SocAiBackendDir ".env"))) {
  Write-Warning "soc-ai-backend\.env bulunamadi; LLM incelemesi kapali kalir (ornek: .env.example)."
}

Push-Location $SingleNodeDir
try {
  docker compose up -d --build
  if ($LASTEXITCODE -ne 0) { throw "docker compose up basarisiz." }
} finally {
  Pop-Location
}

Write-Host "[6/6] Servisler bekleniyor ve ornek WCS senaryolari yukleniyor..."
$BackendReady = $false
for ($i = 0; $i -lt 30; $i++) {
  try {
    $res = Invoke-RestMethod -Uri "http://localhost:8000/health" -TimeoutSec 3
    if ($res.status -eq "ok") { $BackendReady = $true; break }
  } catch {}
  Start-Sleep -Seconds 3
}
if (-not $BackendReady) {
  Write-Warning "soc-ai-backend henuz hazir degil; hazir olunca POST http://localhost:8000/api/demo/seed calistirin."
} else {
  Invoke-RestMethod -Method Post -Uri "http://localhost:8000/api/demo/seed" -TimeoutSec 60 | Out-Null
  Write-Host "Ornek WCS senaryolari yuklendi ve 3-agent inceleme hatti calistirildi."
}

$EnvFile = Join-Path $SingleNodeDir "config\credentials\indexer.env"
$AdminLine = Get-Content $EnvFile | Where-Object { $_ -like "WAZUH_INDEXER_ADMIN_PASSWORD=*" } | Select-Object -First 1
$AdminPass = $AdminLine.Substring("WAZUH_INDEXER_ADMIN_PASSWORD=".Length).Trim()

Write-Host ""
Write-Host "=== KURULUM TAMAMLANDI ===" -ForegroundColor Green
Write-Host "Wazuh Dashboard : https://localhost  (self-signed uyarisini kabul edin)"
Write-Host "Kullanici adi   : admin"
Write-Host "Sifre           : $AdminPass"
Write-Host "Backend Swagger : http://localhost:8000/docs"
Write-Host ""
Write-Host "Inceleme yerleri:"
Write-Host "  1) Sag ustteki 'SOC Investigations' ikonu (yan panel) ve sol menu sekmesi"
Write-Host "  2) Threat intelligence -> Threat Hunting (76 canli finding)"
Write-Host "  3) Security operations -> Case Management (3 otomatik Wazuh Case)"
