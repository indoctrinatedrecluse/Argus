#!/usr/bin/env bash
# Check, lint, test, build (with the ARGUS icon wired in), and optionally
# package, install, and run the ARGUS workspace.
# Cygwin-compatible and safe under `export SHELLOPTS; set -o igncr`.
#
# Usage:
#   ./scripts/build.sh [-run|--run] [--skip-tests] [--release] [--installer]
#                      [-v|--version X] [capture.pcap|capture.pcapng]

set -euo pipefail

RUN=0
SKIP_TESTS=0
RELEASE=0
INSTALLER=0
VERSION=""
CAPTURE_PATH=""

usage() {
    cat <<'EOF'
Usage: ./scripts/build.sh [options] [capture.pcap|capture.pcapng]

Options:
  -run, --run            Launch argus_ui after building, optionally with a capture
  --skip-tests           Skip `blood test`
  --release              Build with --release and stage the dist/ portable bundle + zip
  --installer            Build the Windows Setup installer (requires Inno Setup 6)
  -v, --version X        Version used for bundle/installer names (default: engine_version)
  -h, --help             Show this help message

Icon: assets/argus.ico is embedded into both executables as RT_GROUP_ICON (generated
by scripts/generate_icon.ps1 when missing) and staged at target/assets/argus.ico, the
runtime fallback argus_capture.install_window_icon() uses for the window/taskbar icon.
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
        --installer|-installer|--setup|-setup)
            INSTALLER=1
            shift
            ;;
        --version|-version|-v|--ver)
            if [ "$#" -lt 2 ]; then
                echo "error: $1 requires a value" >&2
                exit 2
            fi
            VERSION="$2"
            shift 2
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

# Windows tooling is reached through PowerShell so POSIX shells never rewrite
# `/Flag` style arguments (ISCC's /D define) into paths.
PS=""
if command -v powershell.exe >/dev/null 2>&1; then
    PS="powershell.exe"
elif command -v powershell >/dev/null 2>&1; then
    PS="powershell"
fi

run_ps_file() {
    if [ -z "$PS" ]; then
        return 1
    fi
    "$PS" -NoProfile -ExecutionPolicy Bypass -File "$@"
}

run_ps_cmd() {
    if [ -z "$PS" ]; then
        return 1
    fi
    "$PS" -NoProfile -ExecutionPolicy Bypass -Command "$1"
}

find_iscc() {
    if command -v ISCC.exe >/dev/null 2>&1; then
        command -v ISCC.exe
        return 0
    fi
    local la
    la="$(to_posix_path "${LOCALAPPDATA:-}")"
    local cand
    for cand in "/cygdrive/c/Program Files (x86)/Inno Setup 6/ISCC.exe" \
        "/c/Program Files (x86)/Inno Setup 6/ISCC.exe" \
        "/cygdrive/c/Program Files/Inno Setup 6/ISCC.exe" \
        "$la/Programs/Inno Setup 6/ISCC.exe"; do
        if [ -n "$cand" ] && [ -x "$cand" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

BLOOD="$(find_blood)"
ensure_clang

if [ -z "$VERSION" ]; then
    MODEL="$REPO_ROOT/argus_core/src/model.blood"
    if [ -f "$MODEL" ]; then
        VERSION="$(grep -oE 'engine_version\(\)[[:space:]]*->[[:space:]]*str[[:space:]]*\{[[:space:]]*"[^"]+"' "$MODEL" | head -1 | sed -E 's/.*"([^"]+)"$/\1/')"
    fi
fi
if [ -z "$VERSION" ]; then
    VERSION="1.0.0"
fi
VERSION="${VERSION#v}"

echo "ARGUS build (root: $REPO_ROOT, version: $VERSION)"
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

UNAME_OUT="$(uname -s 2>/dev/null || echo unknown)"
case "$UNAME_OUT" in
    Linux*|Darwin*)
        EXE_EXT=""
        ;;
    *)
        EXE_EXT=".exe"
        ;;
esac
CLI_POSIX="$REPO_ROOT/target/argus$EXE_EXT"
UI_POSIX="$REPO_ROOT/target/argus_ui$EXE_EXT"
if [ "$HAS_CYGPATH" -eq 1 ] && [[ "$BLOOD" == *.exe ]]; then
    CLI_OUT="$(to_native_path "$CLI_POSIX")"
    UI_OUT="$(to_native_path "$UI_POSIX")"
else
    CLI_OUT="$CLI_POSIX"
    UI_OUT="$UI_POSIX"
fi
UI_RUN="$UI_POSIX"

BUILD_MODE="--dev"
if [ "$RELEASE" -eq 1 ]; then
    BUILD_MODE="--release"
fi

echo "==> blood build argus_cli ($BUILD_MODE)"
"$BLOOD" build "$BUILD_MODE" argus_cli.main -o "$CLI_OUT"

echo "==> blood build argus_ui ($BUILD_MODE)"
"$BLOOD" build "$BUILD_MODE" argus_ui.main -o "$UI_OUT"

ICO="$REPO_ROOT/assets/argus.ico"
if [ ! -f "$ICO" ]; then
    echo "==> assets/argus.ico missing — generating it with scripts/generate_icon.ps1"
    if ! run_ps_file "$(to_native_path "$REPO_ROOT/scripts/generate_icon.ps1")"; then
        echo "warning: icon generation failed; icon wiring will be limited" >&2
    fi
fi

if [ -f "$ICO" ]; then
    # Runtime fallback for argus_capture.install_window_icon(): <exedir>/assets/argus.ico.
    UNAME_ICON="$(uname -s 2>/dev/null || echo unknown)"
    case "$UNAME_ICON" in
        Linux*|Darwin*)
            # Native PE icon embedding is Windows-only; skip even if pwsh is installed on runner.
            ;;
        *)
            mkdir -p "$REPO_ROOT/target/assets"
            cp -f "$ICO" "$REPO_ROOT/target/assets/argus.ico"
            if [ -n "$PS" ]; then
                echo "==> embedding app icon into executables"
                EMBED_PS="$(to_native_path "$REPO_ROOT/scripts/embed_icon.ps1")"
                ICO_WIN="$(to_native_path "$ICO")"
                run_ps_file "$EMBED_PS" -ExePath "$CLI_OUT" -IcoPath "$ICO_WIN" -Verify
                run_ps_file "$EMBED_PS" -ExePath "$UI_OUT" -IcoPath "$ICO_WIN" -Verify
            else
                echo "warning: PowerShell not found; RT_GROUP_ICON embedding skipped (staged file icon only)" >&2
            fi
            ;;
    esac
else
    echo "warning: no assets/argus.ico — icon embedding skipped (run scripts/generate_icon.ps1)" >&2
fi

echo "Build complete:"
echo "  CLI: $CLI_POSIX"
echo "  UI:  $UI_POSIX"
echo "  Icon: $([ -f "$REPO_ROOT/target/assets/argus.ico" ] && printf 'embedded + target/assets/argus.ico staged' || printf 'not available')"

DIST_DIR="$REPO_ROOT/dist"

if [ "$RELEASE" -eq 1 ]; then
    UNAME_S="$(uname -s 2>/dev/null || echo unknown)"
    case "$UNAME_S" in
        Linux*)
            STAGE="$DIST_DIR/argus-v$VERSION-linux-x64-portable"
            TAR="$DIST_DIR/argus-v$VERSION-linux-x64-portable.tar.gz"
            echo "==> staging Linux portable bundle"
            rm -rf "$STAGE" "$TAR"
            mkdir -p "$STAGE/assets" "$STAGE/fixtures" "$STAGE/examples"
            cp -f "$CLI_POSIX" "$STAGE/argus"
            cp -f "$UI_POSIX" "$STAGE/argus_ui"
            chmod +x "$STAGE/argus" "$STAGE/argus_ui"
            cp -f "$REPO_ROOT/LICENSE" "$REPO_ROOT/NOTICE" "$REPO_ROOT/README.md" "$REPO_ROOT/CHANGELOG.md" "$STAGE/"
            [ -f "$REPO_ROOT/assets/argus.png" ] && cp -f "$REPO_ROOT/assets/argus.png" "$STAGE/assets/"
            cp -f "$REPO_ROOT"/fixtures/*.pcap "$REPO_ROOT"/fixtures/*.pcapng "$REPO_ROOT/fixtures/README.md" "$STAGE/fixtures/"
            cp -f "$REPO_ROOT"/examples/*.pcap "$REPO_ROOT"/examples/*.pcapng "$REPO_ROOT/examples/README.md" "$STAGE/examples/"
            tar -czf "$TAR" -C "$DIST_DIR" "$(basename "$STAGE")"
            echo "Portable bundle: $TAR"
            ;;
        Darwin*)
            STAGE="$DIST_DIR/argus-v$VERSION-macos-arm64-portable"
            TAR="$DIST_DIR/argus-v$VERSION-macos-arm64-portable.tar.gz"
            echo "==> staging macOS portable bundle"
            rm -rf "$STAGE" "$TAR"
            mkdir -p "$STAGE/assets" "$STAGE/fixtures" "$STAGE/examples"
            cp -f "$CLI_POSIX" "$STAGE/argus"
            cp -f "$UI_POSIX" "$STAGE/argus_ui"
            chmod +x "$STAGE/argus" "$STAGE/argus_ui"
            cp -f "$REPO_ROOT/LICENSE" "$REPO_ROOT/NOTICE" "$REPO_ROOT/README.md" "$REPO_ROOT/CHANGELOG.md" "$STAGE/"
            [ -f "$REPO_ROOT/assets/argus.png" ] && cp -f "$REPO_ROOT/assets/argus.png" "$STAGE/assets/"
            cp -f "$REPO_ROOT"/fixtures/*.pcap "$REPO_ROOT"/fixtures/*.pcapng "$REPO_ROOT/fixtures/README.md" "$STAGE/fixtures/"
            cp -f "$REPO_ROOT"/examples/*.pcap "$REPO_ROOT"/examples/*.pcapng "$REPO_ROOT/examples/README.md" "$STAGE/examples/"
            tar -czf "$TAR" -C "$DIST_DIR" "$(basename "$STAGE")"
            echo "Portable bundle: $TAR"
            ;;
        *)
            STAGE="$DIST_DIR/argus-v$VERSION-windows-x64-portable"
            ZIP="$DIST_DIR/argus-v$VERSION-windows-x64-portable.zip"
            echo "==> staging portable bundle"
            rm -rf "$STAGE"
            rm -f "$ZIP"
            mkdir -p "$STAGE/assets" "$STAGE/fixtures" "$STAGE/examples"
            cp -f "$CLI_POSIX" "$STAGE/argus.exe"
            cp -f "$UI_POSIX" "$STAGE/argus_ui.exe"
            cp -f "$REPO_ROOT/LICENSE" "$STAGE/"
            cp -f "$REPO_ROOT/NOTICE" "$STAGE/"
            cp -f "$REPO_ROOT/README.md" "$STAGE/"
            cp -f "$REPO_ROOT/CHANGELOG.md" "$STAGE/"
            if [ -f "$ICO" ]; then
                cp -f "$ICO" "$STAGE/assets/argus.ico"
            fi
            cp -f "$REPO_ROOT"/fixtures/*.pcap "$REPO_ROOT"/fixtures/*.pcapng "$REPO_ROOT/fixtures/README.md" "$STAGE/fixtures/"
            cp -f "$REPO_ROOT"/examples/*.pcap "$REPO_ROOT"/examples/*.pcapng "$REPO_ROOT/examples/README.md" "$STAGE/examples/"
            if run_ps_cmd "Compress-Archive -Path '$(to_native_path "$STAGE")\*' -DestinationPath '$(to_native_path "$ZIP")' -Force"; then
                :
            elif command -v zip >/dev/null 2>&1; then
                (cd "$STAGE" && zip -qr "$(to_native_path "$ZIP")" .)
            else
                echo "error: neither PowerShell nor zip is available to build the portable bundle" >&2
                exit 1
            fi
            echo "Portable bundle: $ZIP"
            echo "  SHA-256: $(sha256sum "$ZIP" | cut -d' ' -f1)"
            ;;
    esac
fi

if [ "$INSTALLER" -eq 1 ]; then
    ISCC="$(find_iscc || true)"
    if [ -z "$ISCC" ]; then
        echo "error: Inno Setup 6 (ISCC.exe) not found. Install it with: winget install JRSoftware.InnoSetup" >&2
        exit 1
    fi
    if [ -z "$PS" ]; then
        echo "error: PowerShell is required to drive ISCC.exe without POSIX argument rewriting." >&2
        exit 1
    fi
    echo "==> building Windows Setup installer (Inno Setup)"
    ISCC_WIN="$(to_native_path "$ISCC")"
    ISS_WIN="$(to_native_path "$REPO_ROOT/installer/argus.iss")"
    run_ps_cmd "& '$ISCC_WIN' /DMyAppVersion=$VERSION '$ISS_WIN'; exit \$LASTEXITCODE"
    SETUP="$DIST_DIR/argus-v$VERSION-windows-x64-setup.exe"
    if [ -f "$SETUP" ]; then
        echo "Setup installer: $SETUP"
        echo "  SHA-256: $(sha256sum "$SETUP" | cut -d' ' -f1)"
    fi
fi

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
