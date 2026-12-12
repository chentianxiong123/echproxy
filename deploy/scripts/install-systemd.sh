#!/usr/bin/env bash
# 安装 echproxy 的 systemd user 单元（无需 root，--user 级别）
#
#   ./deploy/scripts/install-systemd.sh                     # 默认 ~/echproxy
#   ./deploy/scripts/install-systemd.sh --dir /opt/echproxy # 自定义目录
#   ./deploy/scripts/install-systemd.sh --no-start          # 只安装不启动
#
# 前置：<dir>/run/echproxy 已存在（make build 生成）
set -euo pipefail

NO_START=0
ECH_DIR="$HOME/echproxy"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-start) NO_START=1; shift ;;
    --dir) ECH_DIR="$2"; shift 2 ;;
    *) echo "未知参数: $1" >&2; exit 1 ;;
  esac
done

log() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }

if [[ ! -x "$ECH_DIR/run/echproxy" ]]; then
  echo "找不到 $ECH_DIR/run/echproxy，先执行 make build" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
UNIT_DIR="$REPO_ROOT/deploy/systemd"
USER_UNIT_DIR="$HOME/.config/systemd/user"

mkdir -p "$USER_UNIT_DIR"
sed -e "s|@ECH_DIR@|$ECH_DIR|g" "$UNIT_DIR/echproxy.service" > "$USER_UNIT_DIR/echproxy.service"
log "installed $USER_UNIT_DIR/echproxy.service"

systemctl --user daemon-reload
if [[ $NO_START -eq 0 ]]; then
  systemctl --user enable --now echproxy.service
  log "echproxy: $(systemctl --user is-active echproxy.service)"
  echo "查看日志: journalctl --user -u echproxy -f"
else
  echo "（未启动）手动启动: systemctl --user start echproxy"
fi
