#!/bin/sh
# golock installer (WP E12S2; E12S4: goreleaser archive artifacts).
#
# Downloads the latest GitHub Release archive for this OS/architecture
# (goreleaser artifacts: golock_<version>_<os>_<arch>.tar.gz), verifies it
# against the release checksums.txt, extracts the binary and installs it
# atomically into a bindir. Idempotent: re-running replaces the binary cleanly.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/ripmav/golock/main/install.sh | sh
#   sh install.sh
#
# Environment:
#   INSTALL_DIR               bindir to install into (default: /usr/local/bin
#                             when writable, else $HOME/.local/bin)
#   GOLOCK_RELEASES_BASE_URL  release base URL (default:
#                             https://github.com/ripmav/golock) — the test
#                             seam for a stub server
#
# External tools (kept deliberately tiny): sh (POSIX), uname, mktemp, tar
# (GNU tar spawns gzip for .tar.gz; macOS bsdtar has it built in),
# curl or wget (one of them), sha256sum or shasum, mv, chmod, rm.
# The latest release tag is resolved via GitHub's releases/latest redirect
# (no API token, no jq).
#
# Windows is not supported by this script: download the archive
# golock_<version>_windows_<arch>.zip (it contains golock.exe) manually from
# https://github.com/ripmav/golock/releases and put golock.exe on your PATH.

set -eu

# fail reports an error on stderr and exits 1.
fail() {
    printf 'install: %s\n' "$1" >&2
    exit 1
}

main() {
    # --- platform detection (uname) ---
    os_name=$(uname -s)
    case "$os_name" in
        Linux)
            os=linux
            ;;
        Darwin)
            os=darwin
            ;;
        MINGW* | MSYS* | CYGWIN*)
            fail "Windows is not supported by this script: download the archive golock_<version>_windows_<arch>.zip (contains golock.exe) manually from https://github.com/ripmav/golock/releases and put golock.exe on your PATH"
            ;;
        *)
            fail "unsupported OS: $os_name (supported: linux, darwin)"
            ;;
    esac
    machine=$(uname -m)
    case "$machine" in
        x86_64 | amd64)
            arch=amd64
            ;;
        arm64 | aarch64)
            arch=arm64
            ;;
        *)
            fail "unsupported architecture: $machine (supported: amd64, arm64)"
            ;;
    esac

    # --- fetcher + checksum tool selection ---
    if command -v curl >/dev/null 2>&1; then
        fetcher=curl
    elif command -v wget >/dev/null 2>&1; then
        fetcher=wget
    else
        fail "neither curl nor wget found: one of them is required"
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        sha_cmd=sha256sum
    elif command -v shasum >/dev/null 2>&1; then
        sha_cmd=shasum
    else
        fail "neither sha256sum nor shasum found: one of them is required"
    fi

    base=${GOLOCK_RELEASES_BASE_URL:-https://github.com/ripmav/golock}
    base=${base%/}

    # --- temp workspace + cleanup trap ---
    tmpdir=$(mktemp -d) || fail "cannot create temp directory"
    tmpbin=""
    trap 'rm -rf "$tmpdir"; [ -z "$tmpbin" ] || rm -f "$tmpbin"' EXIT INT TERM

    # --- resolve the latest release tag via the releases/latest redirect ---
    # (GitHub's redirect — no API token, no jq.)
    tag=""
    if [ "$fetcher" = "curl" ]; then
        # -w '%{url_effective}' follows the redirect and prints the final
        # URL: .../releases/tag/<tag>.
        url_effective=$(curl -fsSLo /dev/null -w '%{url_effective}' "$base/releases/latest") ||
            fail "could not resolve the latest release ($fetcher failed): $base/releases/latest"
        tag=${url_effective##*/tag/}
    else
        # wget: --spider --server-response writes the response headers (with
        # the Location redirect) to stderr; parse them without grep/awk.
        wget --server-response --spider -O /dev/null "$base/releases/latest" \
            2>"$tmpdir/wget-headers" || true
        CR=$(printf '\r')
        while IFS= read -r line; do
            case "$line" in
                *[Ll]ocation:*)
                    loc=${line#*[Ll]ocation: }
                    loc=${loc%"$CR"}
                    case "$loc" in
                        */tag/*) tag=${loc##*/tag/} ;;
                    esac
                    ;;
            esac
        done <"$tmpdir/wget-headers"
    fi
    case "$tag" in
        v*) ;;
        *)
            fail "could not resolve the latest release tag from $base/releases/latest"
            ;;
    esac

    # goreleaser archive naming (pinned in .goreleaser.yaml): the archive is
    # golock_<version>_<os>_<arch>.tar.gz, where <version> is the tag without
    # its leading "v" (v0.1.0 -> 0.1.0 — goreleaser's {{ .Version }}
    # convention; our tags are always lowercase-v from the release workflow).
    version=${tag#v}
    archive="golock_${version}_${os}_${arch}.tar.gz"

    # --- bindir selection ---
    if [ -n "${INSTALL_DIR:-}" ]; then
        bindir=$INSTALL_DIR
    elif [ -w /usr/local/bin ]; then
        bindir=/usr/local/bin
    elif [ -n "${HOME:-}" ]; then
        bindir=$HOME/.local/bin
    else
        fail "no writable install directory found: set INSTALL_DIR"
    fi
    mkdir -p "$bindir" || fail "cannot create install directory $bindir"

    # --- download + verify + extract + atomic install ---
    release_base="$base/releases/download/$tag"
    if [ "$fetcher" = "curl" ]; then
        curl -fsSL --progress-bar -o "$tmpdir/$archive" "$release_base/$archive" ||
            fail "download failed: $release_base/$archive"
        curl -fsSL -o "$tmpdir/checksums.txt" "$release_base/checksums.txt" ||
            fail "download failed: $release_base/checksums.txt"
    else
        wget -O "$tmpdir/$archive" "$release_base/$archive" ||
            fail "download failed: $release_base/$archive"
        wget -O "$tmpdir/checksums.txt" "$release_base/checksums.txt" ||
            fail "download failed: $release_base/checksums.txt"
    fi

    # Verify against checksums.txt (pure-shell parsing — no awk/grep needed).
    # read splits on the default IFS (no IFS= prefix: an empty IFS would
    # disable field splitting and put the whole line into $hash).
    expected=""
    while read -r hash name || [ -n "$hash" ]; do
        [ -n "$hash" ] || continue
        # sha256sum/shasum may mark binary mode with a leading '*'.
        name=${name#'*'}
        if [ "$name" = "$archive" ]; then
            expected=$hash
        fi
    done <"$tmpdir/checksums.txt"
    [ -n "$expected" ] || fail "checksums.txt has no entry for $archive"
    # Digest the download: sha256sum is SHA-256 out of the box, but plain
    # shasum defaults to SHA-1 (40 hex chars) — stock macOS has no
    # sha256sum, so the shasum fallback must pass -a 256 explicitly, or a
    # 40-hex digest would face the 64-hex checksums.txt entry and every
    # install would fail with a misleading "checksum mismatch".
    if [ "$sha_cmd" = "shasum" ]; then
        actual_line=$(shasum -a 256 "$tmpdir/$archive")
    else
        actual_line=$(sha256sum "$tmpdir/$archive")
    fi
    actual=${actual_line%% *}
    if [ "$actual" != "$expected" ]; then
        fail "checksum mismatch for $archive (expected $expected, got $actual)"
    fi

    # Extract the binary from the archive. goreleaser archives carry the
    # binary at the root, alongside their default LICENSE/README* inclusion
    # — only the binary is of interest here.
    mkdir -p "$tmpdir/extract" || fail "cannot create the extraction directory"
    tar -xzf "$tmpdir/$archive" -C "$tmpdir/extract" ||
        fail "cannot extract $archive"
    [ -f "$tmpdir/extract/golock" ] ||
        fail "archive $archive does not contain a golock binary"

    # The binary lands in a temp file INSIDE the bindir, so the final mv is
    # a same-filesystem rename (atomic); a failure leaves nothing behind
    # (the trap removes the temp file).
    tmpbin=$(mktemp "$bindir/.golock.XXXXXX") || fail "cannot create a temp file in $bindir"
    mv -f "$tmpdir/extract/golock" "$tmpbin" || fail "cannot stage the extracted binary"
    chmod 0755 "$tmpbin" || fail "cannot set permissions on $tmpbin"
    mv -f "$tmpbin" "$bindir/golock" || fail "cannot install to $bindir/golock"
    tmpbin=""

    # --- report + PATH hint ---
    printf 'golock %s installed: %s/golock\n' "$tag" "$bindir"
    case ":$PATH:" in
        *":$bindir:"*) ;;
        *)
            printf 'note: %s is not on your PATH — add:\n' "$bindir"
            # The escaped \$PATH stays literal: the hint is meant to be
            # copied, and the user's shell expands it on use.
            printf "  export PATH=\"%s:\$PATH\"\n" "$bindir"
            ;;
    esac
}

main "$@"