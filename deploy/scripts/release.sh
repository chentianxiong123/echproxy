#!/usr/bin/env bash
# 发布：构建 + 打 tag + 推 tag（release 由 CI 自动创建）
#
#   ./deploy/scripts/release.sh v1.2.3
#
# 职责划分：
#   本脚本 —— 本地构建验证 + 打 tag + 推 tag
#   CI（.github/workflows/ci.yml，目前只构建产物）—— tag 推送后可扩展为自动 Release
set -euo pipefail

VER="${1:-}"
DRY_RUN=0
if [[ "${2:-}" == "--dry-run" ]]; then
  DRY_RUN=1
elif [[ "${1:-}" == "--dry-run" ]]; then
  echo "用法: $0 v1.2.3 [--dry-run]" >&2; exit 1
fi
[[ "$VER" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "用法: $0 v1.2.3 [--dry-run]" >&2; exit 1; }
[[ -z "$(git status --porcelain)" ]] || { echo "工作区有未提交改动，先提交" >&2; exit 1; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if git rev-parse -q --verify "refs/tags/$VER" >/dev/null; then
  echo "tag $VER 已存在，先删除或换版本号" >&2
  exit 1
fi

echo "==> 构建 $VER（本地验证）"
make build VERSION="$VER"

echo "==> 交叉编译（本地验证产物）"
mkdir -p dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  GOOS="${target%/*}" GOARCH="${target#*/}" CGO_ENABLED=0 \
    go build -ldflags "-X main.version=$VER" -o "dist/echproxy-${target%/*}-${target#*/}" ./cmd/echproxy
  echo "    dist/echproxy-${target%/*}-${target#*/}"
done

# 校验版本号真的注入了（-X 对不存在的符号会静默失效）
if ! go tool nm dist/echproxy-linux-amd64 | grep -q "main.version"; then
  echo "main.version 符号不存在，版本号注入会静默失效" >&2
  exit 1
fi

if [[ $DRY_RUN -eq 1 ]]; then
  echo
  echo "[dry-run] 演练完成，未打 tag、未推送"
  echo "[dry-run] 真发布将执行: git tag -a $VER && git push origin $VER"
  exit 0
fi

echo "==> 打 tag"
git tag -a "$VER" -m "release $VER"
git push origin "$VER"

echo
echo "完成：$VER（本地验证产物在 dist/，已 gitignore）"
