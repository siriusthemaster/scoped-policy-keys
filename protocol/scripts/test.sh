#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/usr/local/go/bin:${HOME}/.foundry/bin:${HOME}/.local/bin:${PATH}"
bash scripts/bootstrap.sh
SHA=$(git -C .. rev-parse HEAD)
SEED=$(python3 - << PY
import hashlib
print(int(hashlib.sha256(b"$SHA").hexdigest()[:16], 16))
PY
)
echo "fuzz seed from commit $SHA: $SEED"
PROVER_ADDR="${PPK_ADDR:-127.0.0.1:8757}"
PROVER_PID=""
cleanup() {
  if [[ -n "$PROVER_PID" ]]; then
    kill "$PROVER_PID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
if [[ -z "${PPK_ADDR:-}" ]]; then
  export PPK_KEYS="$PWD/prover/keys"
  /tmp/ppk serve "$PROVER_ADDR" >/tmp/ppk-test-serve.log 2>&1 &
  PROVER_PID=$!
  ready=0
  for _ in $(seq 1 900); do
    if python3 - "$PROVER_ADDR" << 'PY'
import socket, sys
host, port = sys.argv[1].split(":")
try:
    socket.create_connection((host, int(port)), timeout=0.2).close()
except OSError:
    raise SystemExit(1)
PY
    then
      ready=1
      break
    fi
    if ! kill -0 "$PROVER_PID" >/dev/null 2>&1; then
      echo "resident prover exited"
      cat /tmp/ppk-test-serve.log
      exit 1
    fi
    sleep 0.2
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "resident prover did not start"
    cat /tmp/ppk-test-serve.log
    exit 1
  fi
  export PPK_ADDR="$PROVER_ADDR"
fi
forge test --fuzz-seed "$SEED"
(cd prover && go test ./...)
python3 test/test_address_privacy.py
