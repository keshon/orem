#!/bin/sh
set -eu
umask 077
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
# Locate the Go command shipped with the panel, or compile the checkout once.
oremctl() {
    if [ -n "${OREM_CTL_BIN:-}" ]; then "$OREM_CTL_BIN" "$@"; return; fi
    if [ ! -f "$ROOT/apps/go.mod" ]; then
        command -v oremctl >/dev/null 2>&1 || die 'The Go controller command is missing'
        command oremctl "$@"
        return
    fi
    fingerprint=$({ sha256sum "$ROOT/apps/go.mod"; find "$ROOT/apps/cmd/oremctl" "$ROOT/apps/internal/stackstate" "$ROOT/apps/internal/profiles" "$ROOT/apps/internal/controller" "$ROOT/apps/internal/deployment" "$ROOT/apps/internal/gateway" "$ROOT/apps/internal/enrollment" "$ROOT/apps/internal/nodepolicy" "$ROOT/apps/internal/alerts" -name '*.go' -type f -print0 | sort -z | xargs -0 sha256sum; } | sha256sum)
    cache="$ROOT/.state/ctl-bin"
    [ ! -L "$ROOT/.state" ] && [ ! -L "$cache" ] || die 'Private controller cache must not be a symlink'
    mkdir -p "$cache"
    binary="$cache/${fingerprint%% *}"
    if [ ! -x "$binary" ]; then
        build_tmp=$(mktemp "$cache/.build.XXXXXX")
        if command -v go >/dev/null 2>&1; then
            if ! go -C "$ROOT/apps" build -trimpath -o "$build_tmp" ./cmd/oremctl; then rm -f "$build_tmp"; return 1; fi
        else
            if ! docker build --target ctl -t orem-ctl:local "$ROOT" >/dev/null ||
               ! docker run --rm --network none --entrypoint cat orem-ctl:local /usr/local/bin/oremctl > "$build_tmp"; then
                rm -f "$build_tmp"
                return 1
            fi
        fi
        chmod 700 "$build_tmp"
        mv "$build_tmp" "$binary"
    fi
    "$binary" "$@"
}


oremctl host "$ROOT" "$@"
