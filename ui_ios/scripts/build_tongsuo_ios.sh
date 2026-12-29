#!/usr/bin/env bash
# 中文脚本说明：在 macOS 上交叉编译 Tongsuo-8.5.0 iOS 静态库 libcrypto.a
# 用法：build_tongsuo_ios.sh [device-arm64|sim-arm64|all]（默认 all）
set -euo pipefail

TARGET_ARG="${1:-all}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UI_IOS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DEPS_BASE="$UI_IOS_DIR/deps/tongsuo"
TONGSUO_VERSION="${TONGSUO_VERSION:-8.5.0}"
MIN_IOS_VERSION="${MIN_IOS_VERSION:-15.0}"

# 优先复用本地源码，否则从 Tongsuo 官方 GitHub Release 下载
TONGSUO_SRC="${TONGSUO_SRC:-}"
if [ -z "$TONGSUO_SRC" ]; then
    if [ -f "$UI_IOS_DIR/../../../third_party/Tongsuo-8.5.0/Configure" ]; then
        TONGSUO_SRC="$(cd "$UI_IOS_DIR/../../../third_party/Tongsuo-8.5.0" && pwd)"
    else
        WORK_SRC="/tmp/Tongsuo-${TONGSUO_VERSION}"
        if [ ! -f "$WORK_SRC/Configure" ]; then
            echo "[INFO] 正在下载 Tongsuo-${TONGSUO_VERSION} 源码..."
            mkdir -p /tmp
            curl -fsSL "https://github.com/Tongsuo-Project/Tongsuo/archive/refs/tags/${TONGSUO_VERSION}.tar.gz" -o "/tmp/tongsuo-${TONGSUO_VERSION}.tar.gz"
            tar -xzf "/tmp/tongsuo-${TONGSUO_VERSION}.tar.gz" -C /tmp
        fi
        TONGSUO_SRC="$WORK_SRC"
    fi
fi

if [ ! -f "$TONGSUO_SRC/Configure" ]; then
    echo "[ERROR] 未找到 Tongsuo 源码 Configure: $TONGSUO_SRC" >&2
    exit 1
fi

build_one() {
    local slice="$1"
    local cfg_target=""
    local sdk_name=""
    local arch_flag=""
    local min_flag=""

    case "$slice" in
        device-arm64)
            cfg_target="ios64-cross"
            sdk_name="iphoneos"
            arch_flag="-arch arm64"
            min_flag="-miphoneos-version-min=${MIN_IOS_VERSION}"
            ;;
        sim-arm64)
            cfg_target="iossimulator-arm64-xcrun"
            sdk_name="iphonesimulator"
            arch_flag="-arch arm64"
            min_flag="-mios-simulator-version-min=${MIN_IOS_VERSION}"
            ;;
        *)
            echo "[ERROR] 不支持的目标切片: $slice（支持 device-arm64 / sim-arm64 / all）" >&2
            exit 1
            ;;
    esac

    local sdk_path
    sdk_path="$(xcrun --sdk "$sdk_name" --show-sdk-path)"
    local build_dir="/tmp/cis_tongsuo_ios_${slice}_build"
    local out_dir="${DEPS_BASE}/${slice}"

    echo "[1/4] 配置 Tongsuo (${slice}, ${cfg_target}, iOS ${MIN_IOS_VERSION})..."
    rm -rf "$build_dir"
    mkdir -p "$build_dir"
    cd "$build_dir"

    export CC="$(xcrun --sdk "$sdk_name" -f clang)"
    export CROSS_TOP="$(dirname "$(dirname "$sdk_path")")"
    export CROSS_SDK="$(basename "$sdk_path")"
    export CFLAGS="${arch_flag} -isysroot ${sdk_path} ${min_flag}"

    if [ "$slice" = "sim-arm64" ]; then
        "$TONGSUO_SRC/Configure" darwin64-arm64-cc \
            no-shared no-tests no-apps no-ui-console no-ssl3 no-comp no-async \
            --prefix="${out_dir}" \
            "${arch_flag}" "-isysroot" "${sdk_path}" "${min_flag}"
    else
        "$TONGSUO_SRC/Configure" "${cfg_target}" \
            no-shared no-tests no-apps no-ui-console no-ssl3 no-comp no-async \
            --prefix="${out_dir}" \
            "${min_flag}"
    fi

    echo "[2/4] 生成头文件并编译 ${slice} libcrypto.a..."
    local ncpu
    ncpu="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
    make -j"$ncpu" build_generated
    make -j"$ncpu" libcrypto.a

    echo "[3/4] 收集头文件与静态库..."
    rm -rf "$out_dir"
    mkdir -p "$out_dir/lib" "$out_dir/include/openssl"
    cp -f libcrypto.a "$out_dir/lib/libcrypto.a"
    cp -rf "$TONGSUO_SRC/include/openssl/." "$out_dir/include/openssl/"
    cp -rf "$build_dir/include/openssl/." "$out_dir/include/openssl/"

    echo "[4/4] 产出信息："
    ls -lh "$out_dir/lib/libcrypto.a"
    lipo -info "$out_dir/lib/libcrypto.a" || true
}

if [ "$TARGET_ARG" = "all" ]; then
    build_one "device-arm64"
    build_one "sim-arm64"
else
    build_one "$TARGET_ARG"
fi

echo "[DONE] Tongsuo iOS (${TARGET_ARG}) 交叉编译完成"
