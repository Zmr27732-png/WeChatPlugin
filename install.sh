#!/bin/bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
WECHAT_PATH="/Applications/WeChat.app"
BACKUP_DIR="$HOME/.wechat_plugin_backup"
BUILD_DIR="$REPO_DIR/build"

if [ ! -d "$WECHAT_PATH" ]; then
    echo "错误：未找到 $WECHAT_PATH，请先从微信官网安装 macOS 版微信。" >&2
    exit 1
fi

if [ -d "$WECHAT_PATH/Contents/_MASReceipt" ]; then
    echo "警告：检测到 App Store 版微信，建议改用微信官网独立安装包以避免沙盒签名问题。" >&2
fi

if /usr/bin/pgrep -xq WeChat; then
    echo "错误：检测到微信正在运行，请先按 Command+Q 完全退出微信后再运行安装脚本。" >&2
    exit 1
fi

WECHAT_VERSION="$(/usr/bin/defaults read "$WECHAT_PATH/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo unknown)"
WECHAT_BUILD="$(/usr/bin/defaults read "$WECHAT_PATH/Contents/Info" CFBundleVersion 2>/dev/null || echo unknown)"
echo "[WeChatPlugin] 当前微信版本：$WECHAT_VERSION ($WECHAT_BUILD)"

# 自动识别核心二进制路径（4.2.x / 4.1.8+ / 4.1.7）
MAIN_BIN="$WECHAT_PATH/Contents/MacOS/WeChat"
CORE_BIN="$MAIN_BIN"
CORE_REL="Contents/MacOS/WeChat"
if [ -f "$WECHAT_PATH/Contents/Resources/wechat.dylib" ]; then
    CORE_BIN="$WECHAT_PATH/Contents/Resources/wechat.dylib"
    CORE_REL="Contents/Resources/wechat.dylib"
elif [ -f "$WECHAT_PATH/Contents/Frameworks/wechat.dylib" ]; then
    CORE_BIN="$WECHAT_PATH/Contents/Frameworks/wechat.dylib"
    CORE_REL="Contents/Frameworks/wechat.dylib"
fi
echo "[WeChatPlugin] 核心模块：$CORE_REL"

# 1. 备份原始文件（首次安装或版本变更时备份）
mkdir -p "$BACKUP_DIR"
BACKED_BUILD=""
if [ -f "$BACKUP_DIR/build_version.txt" ]; then
    BACKED_BUILD="$(cat "$BACKUP_DIR/build_version.txt")"
fi

if [ "$BACKED_BUILD" != "${WECHAT_VERSION}_${WECHAT_BUILD}" ]; then
    echo "[WeChatPlugin] 正在备份原版微信文件到 $BACKUP_DIR ..."
    rm -rf "$BACKUP_DIR"/*
    cp -p "$MAIN_BIN" "$BACKUP_DIR/WeChat"
    if [ "$CORE_BIN" != "$MAIN_BIN" ]; then
        cp -p "$CORE_BIN" "$BACKUP_DIR/wechat.dylib"
    fi
    cp -Rp "$WECHAT_PATH/Contents/_CodeSignature" "$BACKUP_DIR/_CodeSignature"
    /usr/bin/codesign -d --entitlements - --xml "$WECHAT_PATH" > "$BACKUP_DIR/entitlements.plist" 2>/dev/null || true
    echo "$CORE_REL" > "$BACKUP_DIR/core_rel.txt"
    echo "${WECHAT_VERSION}_${WECHAT_BUILD}" > "$BACKUP_DIR/build_version.txt"
else
    echo "[WeChatPlugin] 检测到同版本原始备份，将基于原始文件重新打补丁..."
fi

# 2. 编译无 Dobby 双架构 WeChatHelper.dylib
PLUGIN_INSTALL_PATH="$WECHAT_PATH/Contents/Frameworks/WeChatHelper.dylib"
mkdir -p "$BUILD_DIR"
echo "[WeChatPlugin] 正在编译 WeChatHelper.dylib ..."
/usr/bin/clang++ -dynamiclib -fobjc-arc -O2 -Wall -Wextra \
    -arch x86_64 -arch arm64 -mmacosx-version-min=11.0 \
    -framework Cocoa -framework UserNotifications \
    -install_name "$PLUGIN_INSTALL_PATH" \
    "$REPO_DIR/src/WeChatHelper.mm" \
    -o "$BUILD_DIR/WeChatHelper.dylib"

# 3. 准备并修补核心二进制与主程序
echo "[WeChatPlugin] 正在定位并写入多开与静默防撤回补丁..."
if [ "$CORE_BIN" = "$MAIN_BIN" ]; then
    cp -f "$BACKUP_DIR/WeChat" "$BUILD_DIR/WeChat.patched"
    /usr/bin/python3 "$REPO_DIR/scripts/patch_wechat.py" "$BUILD_DIR/WeChat.patched" \
        --patch-core --inject "$PLUGIN_INSTALL_PATH"
else
    cp -f "$BACKUP_DIR/wechat.dylib" "$BUILD_DIR/wechat.dylib.patched"
    /usr/bin/python3 "$REPO_DIR/scripts/patch_wechat.py" "$BUILD_DIR/wechat.dylib.patched" \
        --patch-core
    cp -f "$BACKUP_DIR/WeChat" "$BUILD_DIR/WeChat.patched"
    /usr/bin/python3 "$REPO_DIR/scripts/patch_wechat.py" "$BUILD_DIR/WeChat.patched" \
        --inject "$PLUGIN_INSTALL_PATH"
fi

# 4. 写入应用包并重签名
echo "[WeChatPlugin] 正在安装文件并重新签名..."
cp -f "$BUILD_DIR/WeChatHelper.dylib" "$PLUGIN_INSTALL_PATH"
cp -f "$BUILD_DIR/WeChat.patched" "$MAIN_BIN"
if [ "$CORE_BIN" != "$MAIN_BIN" ]; then
    cp -f "$BUILD_DIR/wechat.dylib.patched" "$CORE_BIN"
    chmod 755 "$CORE_BIN"
    xattr -dr com.apple.quarantine "$CORE_BIN" 2>/dev/null || true
    /usr/bin/codesign -f -s - --all-architectures "$CORE_BIN"
fi

chmod 755 "$PLUGIN_INSTALL_PATH" "$MAIN_BIN"
xattr -dr com.apple.quarantine "$PLUGIN_INSTALL_PATH" "$MAIN_BIN" 2>/dev/null || true
/usr/bin/codesign -f -s - --all-architectures "$PLUGIN_INSTALL_PATH"

if [ -s "$BACKUP_DIR/entitlements.plist" ] && /usr/bin/plutil -lint "$BACKUP_DIR/entitlements.plist" >/dev/null 2>&1; then
    /usr/bin/codesign -f -s - --entitlements "$BACKUP_DIR/entitlements.plist" --generate-entitlement-der "$WECHAT_PATH"
else
    /usr/bin/codesign -f -s - "$WECHAT_PATH"
fi

# 5. 严格签名校验
/usr/bin/codesign --verify --strict "$PLUGIN_INSTALL_PATH"
if [ "$CORE_BIN" != "$MAIN_BIN" ]; then
    /usr/bin/codesign --verify --strict "$CORE_BIN"
fi
/usr/bin/codesign --verify --strict "$WECHAT_PATH"

echo ""
echo "[WeChatPlugin] 安装成功！现在可以打开微信。"
echo "  - 顶部菜单栏将出现「微信增强」→「登录新微信（多开）」（快捷键 Shift+Command+N）"
echo "  - 也可在终端运行：open -n /Applications/WeChat.app"
echo "  - 如需无损还原原版微信，请运行：bash $REPO_DIR/uninstall.sh"
