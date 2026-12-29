#!/usr/bin/env bash
# Check, lint, test, build (and optionally run) the ARGUS workspace.
# Cygwin-compatible and safe under `export SHELLOPTS; set -o igncr`.
#
# Usage:
#   ./scripts/build.sh [-run|--run] [--skip-tests|-skip-tests] [capture.pcap|capture.pcapng]

set -euo pipefail

RUN=0
SKIP_TESTS=0
RELEASE=0
CAPTURE_PATH=""

usage() {
    cat <<'EOF'
Usage: ./scripts/build.sh [options] [capture.pcap|capture.pcapng]

Options:
  -run, --run                  Launch argus_ui after building
  --skip-tests, -skip-tests    Skip `blood test`
  --release, -release          Build with --release
  -h, --help                   Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        -run|--run)
            RUN=1
            shift
            ;;
        --skip-tests|-skip-tests)
            SKIP_TESTS=1
            shift
            ;;
        --release|-release)
            RELEASE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            if [ "$#" -gt 0 ] && [ -z "$CAPTURE_PATH" ]; then
                CAPTURE_PATH="$1"
                shift
            fi
            if [ "$#" -gt 0 ]; then
                echo "error: unexpected extra argument: $1" >&2
                exit 2
            fi
            ;;
        -*)
            echo "error: unknown flag: $1" >&2
            usage >&2
            exit 2
            ;;
        *)
            if [ -z "$CAPTURE_PATH" ]; then
                CAPTURE_PATH="$1"
                shift
            else
                echo "error: unexpected extra argument: $1" >&2
                exit 2
            fi
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

HAS_CYGPATH=0
if command -v cygpath >/dev/null 2>&1; then
    HAS_CYGPATH=1
fi

to_posix_path() {
    # Strip any trailing CR from inherited Windows environment variables.
    local raw="${1%$'\r'}"
    if [ "$HAS_CYGPATH" -eq 1 ]; then
        cygpath -u "$raw"
    else
        printf '%s\n' "$raw"
    fi
}

to_native_path() {
    local p="$1"
    if [ "$HAS_CYGPATH" -eq 1 ]; then
        cygpath -w "$p"
    else
        printf '%s\n' "$p"
    fi
}

find_blood() {
    if command -v blood >/dev/null 2>&1; then
        command -v blood
        return 0
    fi
    if command -v blood.exe >/dev/null 2>&1; then
        command -v blood.exe
        return 0
    fi
    if [ -n "${BloodPATH:-}" ]; then
        local bp
        bp="$(to_posix_path "$BloodPATH")"
        if [ -x "$bp/blood.exe" ]; then
            printf '%s\n' "$bp/blood.exe"
            return 0
        fi
        if [ -x "$bp/blood" ]; then
            printf '%s\n' "$bp/blood"
            return 0
        fi
    fi
    if [ -x "/cygdrive/c/blood/bin/blood.exe" ]; then
        printf '%s\n' "/cygdrive/c/blood/bin/blood.exe"
        return 0
    fi
    if [ -x "/c/blood/bin/blood.exe" ]; then
        printf '%s\n' "/c/blood/bin/blood.exe"
        return 0
    fi
    echo "error: could not locate blood/blood.exe. Set BloodPATH or add it to PATH." >&2
    exit 1
}

ensure_clang() {
    if command -v clang >/dev/null 2>&1 || command -v clang.exe >/dev/null 2>&1; then
        return 0
    fi
    local dir
    for dir in "/cygdrive/c/Program Files/LLVM/bin" "/c/Program Files/LLVM/bin"; do
        if [ -x "$dir/clang.exe" ]; then
            export PATH="$dir:$PATH"
            return 0
        fi
    done
    echo "error: could not locate clang (Clang 16+ is required for native builds)." >&2
    exit 1
}

BLOOD="$(find_blood)"
ensure_clang

echo "ARGUS build (root: $REPO_ROOT)"
echo "  blood: $BLOOD"

cd "$REPO_ROOT"

echo "==> blood check"
"$BLOOD" check

echo "==> blood lint"
"$BLOOD" lint

if [ "$SKIP_TESTS" -eq 1 ]; then
    echo "==> skipping tests (--skip-tests)"
else
    echo "==> blood test"
    "$BLOOD" test
fi

mkdir -p "$REPO_ROOT/target"

if [ "$HAS_CYGPATH" -eq 1 ] && [[ "$BLOOD" == *.exe ]]; then
    CLI_OUT="$(to_native_path "$REPO_ROOT/target/argus.exe")"
    UI_OUT="$(to_native_path "$REPO_ROOT/target/argus_ui.exe")"
    UI_RUN="$REPO_ROOT/target/argus_ui.exe"
else
    CLI_OUT="$REPO_ROOT/target/argus.exe"
    UI_OUT="$REPO_ROOT/target/argus_ui.exe"
    UI_RUN="$UI_OUT"
fi

BUILD_MODE="--dev"
if [ "$RELEASE" -eq 1 ]; then
    BUILD_MODE="--release"
fi

echo "==> blood build argus_cli ($BUILD_MODE)"
"$BLOOD" build "$BUILD_MODE" argus_cli.main -o "$CLI_OUT"

echo "==> blood build argus_ui ($BUILD_MODE)"
"$BLOOD" build "$BUILD_MODE" argus_ui.main -o "$UI_OUT"

if [ -f "$REPO_ROOT/assets/argus.ico" ] && command -v powershell.exe >/dev/null 2>&1; then
    echo "==> embedding app icon into executables"
    EMBED_PS="$(to_native_path "$REPO_ROOT/scripts/embed_icon.ps1")"
    ICO_WIN="$(to_native_path "$REPO_ROOT/assets/argus.ico")"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$EMBED_PS" -ExePath "$CLI_OUT" -IcoPath "$ICO_WIN"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$EMBED_PS" -ExePath "$UI_OUT"  -IcoPath "$ICO_WIN"
fi

echo "Build complete:"
echo "  CLI: $CLI_OUT"
echo "  UI:  $UI_OUT"

if [ "$RUN" -eq 1 ]; then
    echo "==> launching argus_ui"
    if [ -n "$CAPTURE_PATH" ]; then
        if [ "$HAS_CYGPATH" -eq 1 ]; then
            exec "$UI_RUN" "$(to_native_path "$CAPTURE_PATH")"
        else
            exec "$UI_RUN" "$CAPTURE_PATH"
        fi
    else
        exec "$UI_RUN"
    fi
fi
