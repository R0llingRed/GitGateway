#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${1:-interactive}"
WORK_DIR="$(mktemp -d /tmp/gitgw-sandbox-XXXXXX)"
cleanup() {
  if [[ -n "${GW_PID:-}" ]]; then
    kill "$GW_PID" 2>/dev/null || true
    wait "$GW_PID" 2>/dev/null || true
  fi
  if [[ "$MODE" == "--once" ]]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

echo "[1/4] 编译 gitgw、gitgw-ssh、gitgw-git 与 gitgw-agent..."
mkdir -p bin
go build -o bin/gitgw ./cmd/gitgw
go build -o bin/gitgw-ssh ./cmd/gitgw-ssh
go build -o bin/gitgw-git ./cmd/gitgw-git
go build -o bin/gitgw-agent ./cmd/gitgw-agent

if [[ ! -f web/dist/index.html ]]; then
  echo "[*] 构建前端控制台..."
  (cd web && npm install && npm run build)
fi

echo "[2/4] 启动 GitGateway (HTTPS MITM :18080 | SSH Bastion :12222 | Web Console :19090)..."
DATA_DIR="$WORK_DIR/data"
./bin/gitgw \
  --proxy-addr "127.0.0.1:18080" \
  --ssh-addr "127.0.0.1:12222" \
  --admin-addr "127.0.0.1:19090" \
  --data-dir "$DATA_DIR" \
  --web-dist "$ROOT_DIR/web/dist" \
  --upstream-insecure-skip-verify=true >"$WORK_DIR/gitgw.log" 2>&1 &
GW_PID=$!

for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:19090/api/v1/health >/dev/null 2>&1; then
    break
  fi
  sleep 0.3
done

echo "[3/4] 验证 SecOps 控制台与 API..."
curl -fsS -I http://127.0.0.1:19090/ | head -n 5
curl -fsS http://127.0.0.1:19090/api/v1/enroll/ca-bundle.crt -o "$WORK_DIR/ca-bundle.crt"

if [[ "$MODE" == "--once" ]]; then
  echo "[4/4] 冒烟校验 stats、self-hosted-guard 与 gitgw-agent 心跳..."
  ./bin/gitgw-agent --once \
    --admin-url http://127.0.0.1:19090 \
    --proxy-url http://127.0.0.1:18080 \
    --ssh-addr 127.0.0.1:12222 \
    --agent-dir "$WORK_DIR/agent-data" \
    --git-shim "$ROOT_DIR/bin/gitgw-git" \
    --ssh-shim "$ROOT_DIR/bin/gitgw-ssh"
  curl -fsS http://127.0.0.1:19090/api/v1/settings/self-hosted-guard
  echo ""
  curl -fsS http://127.0.0.1:19090/api/v1/agents
  echo ""
  curl -fsS http://127.0.0.1:19090/api/v1/stats
  echo ""
  echo "Sandbox --once check PASSED."
  exit 0
fi

echo ""
echo "================================================================"
echo "  GitGateway 沙箱已启动！"
echo "  管理控制台: http://127.0.0.1:19090"
echo "  HTTPS 代理: http://127.0.0.1:18080"
echo "  SSH 跳板:   127.0.0.1:12222"
echo "  合并证书包: $WORK_DIR/ca-bundle.crt"
echo "  按 Ctrl+C 停止沙箱"
echo "================================================================"
wait "$GW_PID"
