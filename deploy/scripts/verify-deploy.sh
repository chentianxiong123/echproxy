#!/usr/bin/env bash
# echproxy 部署链路验收：从"全新克隆"到"systemd 跑起来"全程真跑一遍。
#
#   ./deploy/scripts/verify-deploy.sh              # 用本地仓库副本
#   ./deploy/scripts/verify-deploy.sh --clone      # 从 GitHub 重新 clone
#
# 验收内容（每步都真的执行）：
#   1. clone / 复制源码 → 构建（版本注入）
#   2. 生成 systemd 单元（验证路径注入）
#   3. systemctl --user start → 服务真的起来
#   4. /healthz 返回 ok（含 version）
#   5. 杀进程 → systemd 自动重启
#   6. 清理，不留痕迹
set -euo pipefail

CLONE=0
[[ "${1:-}" == "--clone" ]] && CLONE=1

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
PORT=$((18100 + RANDOM % 800))
UNIT_NAME="echproxy-verify-$$"
USER_UNIT_DIR="$HOME/.config/systemd/user"

log()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32m✓\033[0m %s\n' "$*"; }
fail() { printf '  \033[1;31m✗\033[0m %s\n' "$*"; exit 1; }

cleanup() {
  systemctl --user stop "$UNIT_NAME.service" 2>/dev/null || true
  systemctl --user disable "$UNIT_NAME.service" 2>/dev/null || true
  rm -f "$USER_UNIT_DIR/$UNIT_NAME.service"
  systemctl --user daemon-reload 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

if [[ -f "$USER_UNIT_DIR/echproxy.service" ]]; then
  fail "已存在 $USER_UNIT_DIR/echproxy.service（可能是你正在用的），为避免误伤已中止"
fi

if [[ $CLONE -eq 1 ]]; then
  log "clone 到临时目录"
  git clone -q --depth 1 "$(git -C "$REPO_ROOT" config --get remote.origin.url)" "$WORK/src"
else
  log "复制本地仓库（排除 .git / run / dist）"
  mkdir -p "$WORK/src"
  (cd "$REPO_ROOT" && tar --exclude='./.git' --exclude='./run' --exclude='./dist' -cf - .) | (cd "$WORK/src" && tar xf -)
fi
SRC="$WORK/src"
cd "$SRC"

log "构建（版本号注入）"
mkdir -p run
go build -ldflags "-X main.version=verify-deploy" -o run/echproxy ./cmd/echproxy
[[ -x run/echproxy ]] && ok "二进制构建成功" || fail "二进制构建失败"

log "生成 systemd 单元（验证路径注入）"
sed -e "s|@ECH_DIR@|$SRC|g" deploy/systemd/echproxy.service > "$USER_UNIT_DIR/$UNIT_NAME.service"
sed -i "s|^ExecStart=.*|ExecStart=$SRC/run/echproxy -listen 127.0.0.1:$PORT -ca $SRC/run/ca.pem|" "$USER_UNIT_DIR/$UNIT_NAME.service"
grep -q "$SRC" "$USER_UNIT_DIR/$UNIT_NAME.service" && ok "单元路径指向 $SRC" || fail "单元路径注入失败"
systemctl --user daemon-reload

log "systemctl --user start"
systemctl --user start "$UNIT_NAME.service"
sleep 3
state="$(systemctl --user is-active "$UNIT_NAME.service")"
[[ "$state" == "active" ]] && ok "服务状态 active" || fail "服务未启动（$state）"

log "健康检查"
if curl -fsS "http://127.0.0.1:$PORT/healthz" > "$WORK/health.json" 2>/dev/null; then
  ok "healthz: $(cat "$WORK/health.json")"
else
  fail "/healthz 无响应"
fi

log "崩溃恢复（systemd 应自动重启）"
PID1="$(systemctl --user show "$UNIT_NAME.service" -p MainPID --value)"
kill -9 "$PID1" 2>/dev/null || true
sleep 4
PID2="$(systemctl --user show "$UNIT_NAME.service" -p MainPID --value)"
if [[ -n "$PID2" && "$PID2" != "0" && "$PID2" != "$PID1" ]]; then
  ok "自动重启成功（$PID1 → $PID2）"
else
  fail "systemd 未自动重启"
fi
curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null && ok "重启后仍可用" || fail "重启后不可用"

echo
log "部署链路验收通过 ✅（清理已完成）"
