#!/usr/bin/env bash
# 手元でも Actions でも同じ形で回す：./run.sh [--base <sha>] [--level N] [--out ci-out]（調べるリポの中で呼ぶ）
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHONPATH="$HERE${PYTHONPATH:+:$PYTHONPATH}" exec python3 -m cikit "$@"
