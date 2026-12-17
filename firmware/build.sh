#!/usr/bin/env bash
# Reproducible Docker builder & NixOS/Linux flasher for Krux SHRINCS-only K210 POC.
#
# Usage:
#   ./firmware/build.sh build [wonder_mv|yahboom|all]
#   ./firmware/build.sh flash <wonder_mv|yahboom> [/dev/ttyUSB0]
#
# Environment overrides:
#   KRUX_ROOT       Path to Krux checkout with initialized submodules (default: ../krux)
#   TOOLCHAIN_JOBS  Parallel make jobs for build-base toolchain (default: nproc or 8)
#   BASE_IMAGE      Optional prebuilt build-base image tag (default: build-base)
#   BAUDRATE        Serial baudrate for flashing (default: 2000000)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KRUX_ROOT="${KRUX_ROOT:-$ROOT/../krux}"
OUT_BASE="${OUT_BASE:-$ROOT/build}"
BAUDRATE="${BAUDRATE:-2000000}"
KBOOT_SLOT_MAX_BYTES=3145728 # 0x300000 (Kboot bootloader_hi limit; slots at 0x080000 / 0x390000)

if [ -z "${TOOLCHAIN_JOBS:-}" ]; then
    if command -v nproc >/dev/null 2>&1; then
        TOOLCHAIN_JOBS="$(nproc)"
    elif command -v sysctl >/dev/null 2>&1; then
        TOOLCHAIN_JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 8)"
    else
        TOOLCHAIN_JOBS=8
    fi
fi

panic() {
    printf "ERROR: %s\n" "$1" >&2
    exit 1
}

normalize_device() {
    case "$1" in
        wonder_mv|maixpy_wonder_mv|wonder-mv)
            echo "maixpy_wonder_mv"
            ;;
        yahboom|maixpy_yahboom)
            echo "maixpy_yahboom"
            ;;
        *)
            panic "Unsupported device '$1'. Supported targets: wonder_mv, yahboom, all."
            ;;
    esac
}

board_for_device() {
    case "$1" in
        maixpy_wonder_mv) echo "dan" ;;
        maixpy_yahboom)   echo "goE" ;;
        *) panic "Unknown device: $1" ;;
    esac
}

check_krux_submodules() {
    [ -d "$KRUX_ROOT/src/krux" ] || panic "KRUX_ROOT/src/krux not found at: $KRUX_ROOT"
    [ -f "$KRUX_ROOT/firmware/MaixPy/components/micropython/CMakeLists.txt" ] || \
        panic "MaixPy submodule missing under $KRUX_ROOT/firmware/MaixPy (run: git -C \"$KRUX_ROOT\" submodule update --init --recursive)"
    [ -f "$KRUX_ROOT/firmware/Kboot/build/BUILD.sh" ] || \
        panic "Kboot submodule missing under $KRUX_ROOT/firmware/Kboot"
    [ -d "$KRUX_ROOT/vendor/embit/src/embit" ] || \
        panic "embit submodule missing under $KRUX_ROOT/vendor/embit"
    [ -f "$KRUX_ROOT/firmware/MaixPy/components/micropython/port/src/bc-ur/setup.py" ] || \
        panic "bc-ur submodule missing under $KRUX_ROOT/firmware/MaixPy/components/micropython/port/src/bc-ur"
}

check_poc_firmware_sources() {
    [ -f "$ROOT/firmware/modshrincs/modshrincs.c" ] || panic "Missing firmware/modshrincs/modshrincs.c"
    [ -f "$ROOT/firmware/py/_boot.py" ] || panic "Missing firmware/py/_boot.py"
    [ -d "$ROOT/firmware/py/shrincs_hw" ] || panic "Missing firmware/py/shrincs_hw/"
    [ -f "$ROOT/src/shrincs_core/shrincs.c" ] || panic "Missing src/shrincs_core/shrincs.c"
}

stage_build_context() {
    local stage_dir="$1"
    mkdir -p "$stage_dir/krux"
    cp "$ROOT/firmware/Dockerfile" "$stage_dir/Dockerfile"
    cp "$ROOT/firmware/patch_maixpy.py" "$stage_dir/patch_maixpy.py"
    cp -R "$ROOT/src/shrincs_core" "$stage_dir/shrincs_core"
    cp -R "$ROOT/firmware/modshrincs" "$stage_dir/modshrincs"
    cp -R "$ROOT/firmware/py" "$stage_dir/py"

    # Stage clean copies from KRUX_ROOT without modifying KRUX_ROOT
    cp -R "$KRUX_ROOT/vendor" "$stage_dir/krux/vendor"
    cp -R "$KRUX_ROOT/firmware" "$stage_dir/krux/firmware"
    cp -R "$KRUX_ROOT/src" "$stage_dir/krux/src"

    # Strip .git metadata and previous build outputs from staging to keep context small
    find "$stage_dir" -name '.git' -prune -exec rm -rf {} + 2>/dev/null || true
    find "$stage_dir" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
    rm -rf "$stage_dir/krux/firmware/MaixPy/projects/"*/build 2>/dev/null || true
}

build_device() {
    local device="$1"
    local stage_dir="$2"
    local image_tag="krux-shrincs-builder:${device}"
    local out_dir="$OUT_BASE/$device"

    echo "=== Building ${device} (TOOLCHAIN_JOBS=${TOOLCHAIN_JOBS}) ==="
    local extra_args=()
    if [ -n "${BASE_IMAGE:-}" ]; then
        extra_args+=(--build-arg "BASE_IMAGE=${BASE_IMAGE}")
    fi

    DOCKER_DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-linux/amd64}" \
    docker build \
        --platform linux/amd64 \
        -t "$image_tag" \
        --build-arg "DEVICE=${device}" \
        --build-arg "TOOLCHAIN_JOBS=${TOOLCHAIN_JOBS}" \
        "${extra_args[@]}" \
        "$stage_dir"

    mkdir -p "$out_dir"
    local cid
    cid="$(docker create "$image_tag")"
    trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' RETURN
    docker cp "${cid}:/src/firmware/Kboot/build/firmware.bin" "$out_dir/firmware.bin"
    docker cp "${cid}:/src/firmware/Kboot/build/kboot.kfpkg" "$out_dir/kboot.kfpkg"
    docker rm -f "$cid" >/dev/null
    trap - RETURN

    local fsize
    fsize="$(wc -c < "$out_dir/firmware.bin" | tr -d '[:space:]')"
    echo "Built $out_dir/firmware.bin (${fsize} bytes / max ${KBOOT_SLOT_MAX_BYTES} bytes)"
    if [ "$fsize" -gt "$KBOOT_SLOT_MAX_BYTES" ]; then
        panic "firmware.bin (${fsize} bytes) exceeds Kboot slot limit (${KBOOT_SLOT_MAX_BYTES} bytes)!"
    fi

    (
        cd "$out_dir"
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum firmware.bin kboot.kfpkg > SHA256SUMS
        else
            shasum -a 256 firmware.bin kboot.kfpkg > SHA256SUMS
        fi
        cat SHA256SUMS
    )
}

detect_ch340_port() {
    local dev_path
    for dev_path in /dev/ttyUSB*; do
        if [ -e "$dev_path" ]; then
            echo "$dev_path"
            return 0
        fi
    done
    return 1
}

flash_device() {
    local device="$1"
    local port="${2:-}"
    local board
    board="$(board_for_device "$device")"
    local image_tag="krux-shrincs-builder:${device}"
    local kfpkg="$OUT_BASE/$device/kboot.kfpkg"

    [ -f "$kfpkg" ] || panic "Missing $kfpkg — run: ./firmware/build.sh build ${device}"
    if [ -z "$port" ]; then
        port="$(detect_ch340_port)" || panic "No /dev/ttyUSB* device found. Connect ${device} and pass port explicitly."
    fi
    [ -e "$port" ] || panic "Serial port not found: $port"

    echo "Flashing ${device} (board=${board}, port=${port}, baud=${BAUDRATE})"
    if [ -f "$OUT_BASE/$device/SHA256SUMS" ]; then
        cat "$OUT_BASE/$device/SHA256SUMS"
    fi

    docker run --rm -it \
        --device="${port}:/dev/ttyUSB0" \
        -v "$OUT_BASE/$device:/artifacts:ro" \
        -w /src/firmware/Kboot/build \
        "$image_tag" \
        /kruxenv/bin/python ktool.py -B "$board" -p /dev/ttyUSB0 -b "$BAUDRATE" /artifacts/kboot.kfpkg
}

cmd="${1:-}"
case "$cmd" in
    build)
        target="${2:-all}"
        check_krux_submodules
        check_poc_firmware_sources
        STAGE_DIR="$(mktemp -d)"
        trap 'rm -rf "$STAGE_DIR"' EXIT
        echo "Staging build context from KRUX_ROOT=$KRUX_ROOT ..."
        stage_build_context "$STAGE_DIR"
        if [ "$target" = "all" ]; then
            build_device "maixpy_wonder_mv" "$STAGE_DIR"
            build_device "maixpy_yahboom" "$STAGE_DIR"
        else
            dev="$(normalize_device "$target")"
            build_device "$dev" "$STAGE_DIR"
        fi
        echo "DONE: firmware artifacts ready under $OUT_BASE/"
        ;;
    flash)
        [ $# -ge 2 ] || panic "Usage: ./firmware/build.sh flash <wonder_mv|yahboom> [/dev/ttyUSB0]"
        dev="$(normalize_device "$2")"
        flash_device "$dev" "${3:-}"
        ;;
    *)
        cat <<'USAGE'
Usage:
  ./firmware/build.sh build [wonder_mv|yahboom|all]
  ./firmware/build.sh flash <wonder_mv|yahboom> [/dev/ttyUSB0]
USAGE
        exit 1
        ;;
esac
