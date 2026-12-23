#!/usr/bin/env bash
# Build credmgr-session-watch (register X09, docs/32 §4.3, ADR-188). Usage: build.sh [--test] [OUT_DIR]
#   default OUT_DIR = v2/target/native; the binary is OUT_DIR/credmgr-session-watch.
#   --test  builds the TEST variant as credmgr-session-watch-test: it also takes `--emit <event>` (print one event
#           after `ready`), so a Mac can prove the broker locks from a real helper process without sleeping. It is
#           never packaged (release.sh and release-app.sh build the production variant only).
# Needs Xcode's swiftc. Targets macOS 13.1 on Apple Silicon, ad-hoc signed - the same as credmgr-presence.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAME=credmgr-session-watch; EXTRA=()
if [[ "${1:-}" == "--test" ]]; then NAME=credmgr-session-watch-test; EXTRA=(-D SESSIONWATCH_TEST); shift; fi
OUT="${1:-$HERE/../../../target/native}"; mkdir -p "$OUT"
swiftc -O -target arm64-apple-macos13.1 ${EXTRA[@]+"${EXTRA[@]}"} "$HERE/main.swift" -o "$OUT/$NAME"
codesign --force --sign - "$OUT/$NAME" >/dev/null 2>&1 || true
echo "$OUT/$NAME"
