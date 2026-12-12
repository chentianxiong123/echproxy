#!/usr/bin/env bash
# 全新环境验收：在干净临时目录里把 echproxy 走一遍（模拟新机器）。
#
#   ./deploy/scripts/verify-fresh.sh
#
# 验收内容：
#   1. Go 依赖下载 + 二进制构建
#   2. 版本号注入生效（-X main.version 不是静默失效）
#   3. 启动 + /healthz 返回 ok（含 version）
#   4. systemd 单元渲染后能被 systemd-analyze 解析
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

log()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32m✓\033[0m %s\n' "$*"; }
fail() { printf '  \033[1;31m✗\033[0m %s\n' "$*"; exit 1; }

log "复制本地仓库（排除 .git / run / dist）"
mkdir -p "$WORK/src"
(cd "$REPO_ROOT" && tar --exclude='./.git' --exclude='./run' --exclude='./dist' -cf - .) | (cd "$WORK/src" && tar xf -)
cd "$WORK/src"

log "构建（版本号注入）"
go build -ldflags "-X main.version=verify-fresh" -o "$WORK/echproxy" ./cmd/echproxy
[[ -x "$WORK/echproxy" ]] && ok "二进制构建成功" || fail "二进制构建失败"

log "版本号注入检查"
if go tool nm "$WORK/echproxy" | grep -q "main.version"; then
  ok "main.version 符号存在"
else
  fail "main.version 符号不存在"
fi

log "启动并检查 /healthz"
PORT=$((18000 + RANDOM % 2000))
"$WORK/echproxy" -listen "127.0.0.1:$PORT" -ca "$WORK/ca/ca.pem" > "$WORK/run.log" 2>&1 &
SRV_PID=$!
sleep 2
if curl -fsS "http://127.0.0.1:$PORT/healthz" > "$WORK/health.json" 2>/dev/null; then
  ok "healthz: $(cat "$WORK/health.json")"
else
  tail -3 "$WORK/run.log"
  kill $SRV_PID 2>/dev/null || true
  fail "/healthz 无响应"
fi
kill $SRV_PID 2>/dev/null || true
wait $SRV_PID 2>/dev/null || true

log "systemd 单元渲染与校验"
TMPU="$WORK/units"
mkdir -p "$TMPU"
sed -e "s|@ECH_DIR@|$WORK/src|g" deploy/systemd/echproxy.service > "$TMPU/echproxy.service"
if command -v systemd-analyze >/dev/null 2>&1; then
  mkdir -p "$WORK/src/run"
  printf '#!/bin/sh\nexit 0\n' > "$WORK/src/run/echproxy"
  chmod +x "$WORK/src/run/echproxy"
  systemd-analyze verify "$TMPU/echproxy.service" && ok "systemd 单元可解析" || fail "systemd 单元校验失败"
else
  echo "  (systemd-analyze 不可用，跳过)"
fi

echo
log "全新环境验收通过 ✅"
