#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v pwsh >/dev/null 2>&1; then
  echo "PowerShell 7 is required so every platform uses the same release pipeline." >&2
  exit 1
fi

exec pwsh -NoProfile -File "$SCRIPT_DIR/build_release.ps1"
