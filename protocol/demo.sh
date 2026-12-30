#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export PATH="/usr/local/go/bin:${HOME}/.foundry/bin:${PATH}"
bash scripts/bootstrap.sh
python3 -u demo.py
