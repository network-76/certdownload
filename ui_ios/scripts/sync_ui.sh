#!/usr/bin/env bash
# 中文脚本说明：将唯一前端真源 ui_shared/ 同步至 ui_ios/Resources/ui/
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UI_IOS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC_UI="$UI_IOS_DIR/../ui_shared"
DST_UI="$UI_IOS_DIR/Resources/ui"

if [ ! -d "$SRC_UI" ]; then
    echo "[ERROR] 未找到前端真源目录: $SRC_UI" >&2
    exit 1
fi

rm -rf "$DST_UI"
mkdir -p "$DST_UI"
cp -rf "$SRC_UI/." "$DST_UI/"
echo "[OK] 已同步 ui_shared/ -> Resources/ui/"
ls -1 "$DST_UI"

