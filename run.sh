#!/usr/bin/env bash
# 手元でも Actions でも同じ形で回す。調べるリポの中で呼ぶ：
#   /path/to/ci-kit/run.sh [--base <sha>] [--group static|exec|all] [--level N] [--out <dir>]
# ci-kit の場所に移ってから動かす（調べるリポの中の同名のパッケージに置き換えられないように）
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(pwd)"
OUT="$ROOT/ci-out"
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$(cd "$(dirname "$2")" 2>/dev/null && pwd)/$(basename "$2")"; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
cd /
PYTHONPATH="$HERE" exec python3 -P -m cikit --root "$ROOT" --out "$OUT" "${args[@]}"
