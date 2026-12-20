#!/bin/bash
set -euo pipefail

WECHAT_PATH="/Applications/WeChat.app"
BACKUP_DIR="$HOME/.wechat_plugin_backup"

if /usr/bin/pgrep -xq WeChat; then
    echo "错误：检测到微信正在运行，请先按 Command+Q 完全退出微信后再运行还原脚本。" >&2
    exit 1
fi

if [ ! -f "$BACKUP_DIR/WeChat" ] || [ ! -d "$BACKUP_DIR/_CodeSignature" ]; then
    echo "错误：未找到有效备份目录 $BACKUP_DIR，可直接重新安装微信官网安装包覆盖恢复。" >&2
    exit 1
fi

CORE_REL="$(cat "$BACKUP_DIR/core_rel.txt" 2>/dev/null || echo "Contents/MacOS/WeChat")"

echo "[WeChatPlugin] 正在恢复原版微信..."
rm -f "$WECHAT_PATH/Contents/Frameworks/WeChatHelper.dylib"
rm -f "$WECHAT_PATH/Contents/MacOS/WeChatHelper.dylib"
cp -pf "$BACKUP_DIR/WeChat" "$WECHAT_PATH/Contents/MacOS/WeChat"

if [ "$CORE_REL" != "Contents/MacOS/WeChat" ] && [ -f "$BACKUP_DIR/wechat.dylib" ]; then
    cp -pf "$BACKUP_DIR/wechat.dylib" "$WECHAT_PATH/$CORE_REL"
fi

rm -rf "$WECHAT_PATH/Contents/_CodeSignature"
cp -Rp "$BACKUP_DIR/_CodeSignature" "$WECHAT_PATH/Contents/_CodeSignature"

/usr/bin/codesign --verify --strict "$WECHAT_PATH"
echo "[WeChatPlugin] 已 100% 还原至腾讯原版签名状态！"
