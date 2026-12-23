#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_REPO="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORKSPACE_ROOT="$(dirname "${BACKEND_REPO}")"
FRONTEND_REPO="${1:-${WORKSPACE_ROOT}/seng_491_team02_frontend}"
WAZUH_DOCKER_DIR="${2:-${WORKSPACE_ROOT}/wazuh-docker}"

PLUGIN_DIR="${FRONTEND_REPO}/wazuh-soc-plugin"
SOC_AI_BACKEND_DIR="${BACKEND_REPO}/soc-ai-backend"
SINGLE_NODE_DIR="${WAZUH_DOCKER_DIR}/single-node"

[[ -d "${PLUGIN_DIR}" ]] || { echo "Frontend plugin not found: ${PLUGIN_DIR}" >&2; exit 1; }
[[ -d "${SOC_AI_BACKEND_DIR}" ]] || { echo "SOC-AI backend not found: ${SOC_AI_BACKEND_DIR}" >&2; exit 1; }

echo "[1/6] Checking Docker..."
docker info --format '{{.ServerVersion}}' >/dev/null

MAX_MAP="$(docker run --rm alpine cat /proc/sys/vm/max_map_count)"
if [[ "${MAX_MAP}" -lt 262144 ]]; then
  echo "Setting vm.max_map_count=262144..."
  docker run --rm --privileged alpine sysctl -w vm.max_map_count=262144 >/dev/null
fi

echo "[2/6] Preparing wazuh-docker v5.0.0 at ${WAZUH_DOCKER_DIR}..."
if [[ ! -d "${WAZUH_DOCKER_DIR}" ]]; then
  git clone -c core.autocrlf=false --depth 1 --branch v5.0.0 \
    https://github.com/wazuh/wazuh-docker.git "${WAZUH_DOCKER_DIR}"
fi

echo "[3/6] Generating SSL certificates and credentials..."
if [[ ! -f "${SINGLE_NODE_DIR}/wazuh-certs-tool.sh" ]]; then
  curl -fsSL -o "${SINGLE_NODE_DIR}/wazuh-certs-tool.sh" \
    https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-certs-tool-5.0.0.sh
fi
cp -f "${SCRIPT_DIR}/config.yml" "${SINGLE_NODE_DIR}/config.yml"

if [[ ! -f "${SINGLE_NODE_DIR}/config/credentials/indexer.env" ]]; then
  docker run --rm -v "${WAZUH_DOCKER_DIR}:/work" -w /work/single-node ubuntu:24.04 bash -c \
    "set -e; apt-get update -qq && apt-get install -y -qq openssl >/dev/null; sed -i 's/\r$//' config.yml wazuh-certs-tool.sh; chmod +x wazuh-certs-tool.sh ../tools/utils/deployment/certificates-conf.sh ../tools/utils/deployment/credentials-conf.sh; bash ../tools/utils/deployment/certificates-conf.sh --cert --copy --priv; bash ../tools/utils/deployment/credentials-conf.sh"
else
  echo "Keeping existing certificates and credentials."
fi

echo "[4/6] Building socInvestigations plugin..."
docker run --rm -v "${PLUGIN_DIR}:/plugin" -w /plugin node:22-alpine \
  sh -c "npm install --no-audit --no-fund && node scripts/build.mjs"

echo "[5/6] Writing docker-compose.override.yml and starting stack..."
cat > "${SINGLE_NODE_DIR}/docker-compose.override.yml" <<EOF
services:
  wazuh.indexer:
    environment:
      - OPENSEARCH_JAVA_OPTS=-Xms\${INDEXER_HEAP_SIZE:-4g} -Xmx\${INDEXER_HEAP_SIZE:-4g}

  wazuh.dashboard:
    environment:
      - SOC_AI_BACKEND_URL=http://soc-ai-backend:8000
    volumes:
      - ${PLUGIN_DIR}/build/opensearch-dashboards/socInvestigations:/usr/share/wazuh-dashboard/plugins/socInvestigations:ro

  soc-ai-backend:
    build:
      context: ${SOC_AI_BACKEND_DIR}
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
      - path: ${SOC_AI_BACKEND_DIR}/.env
        required: false
    environment:
      - WAZUH_INDEXER_URL=https://wazuh.indexer:9200
      - WAZUH_INDEXER_USER=admin
      - WAZUH_INDEXER_VERIFY_SSL=false
EOF

if [[ ! -f "${SOC_AI_BACKEND_DIR}/.env" ]]; then
  echo "NOTE: ${SOC_AI_BACKEND_DIR}/.env not found, so the LLM investigation stays off (see .env.example)."
fi

(cd "${SINGLE_NODE_DIR}" && docker compose up -d --build)

echo "[6/6] Waiting for soc-ai-backend and seeding demo WCS scenarios..."
for _ in $(seq 1 30); do
  if curl -fsS http://localhost:8000/health >/dev/null 2>&1; then
    curl -fsS -X POST http://localhost:8000/api/demo/seed >/dev/null
    echo "Demo scenarios seeded and 3-agent pipeline executed."
    break
  fi
  sleep 3
done

ADMIN_PASS="$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' "${SINGLE_NODE_DIR}/config/credentials/indexer.env" | cut -d= -f2-)"
echo ""
echo "=== KURULUM TAMAMLANDI ==="
echo "Wazuh Dashboard : https://localhost"
echo "Kullanici adi   : admin"
echo "Sifre           : ${ADMIN_PASS}"
echo "Backend Swagger : http://localhost:8000/docs"
