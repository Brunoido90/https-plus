#!/usr/bin/env bash
# Positive and negative tests. Only localhost; does not scan any external host.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${1:-$root/target/debug/https-plus}"
bin="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve())' "$bin")"
[[ -x "$bin" ]] || { echo "Build first: cargo build" >&2; exit 1; }
work="$(mktemp -d "$root/.smoke.XXXXXXXX")"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
bash "$root/scripts/dev-pki.sh" "$work/pki" >"$work/pki.log" 2>&1 || { cat "$work/pki.log"; exit 1; }
# Ports are selected by the OS and released before use; CI runs in isolation.
read -r public_port mutual_port backend_port < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(3)]
for sock in sockets: sock.bind(("127.0.0.1", 0))
print(*(sock.getsockname()[1] for sock in sockets))
PY
)
config() {
  local profile="$1" port="$2"
  cat > "$work/$profile.toml" <<TOML
bind = "127.0.0.1:$port"
authority = "localhost:$port"
profile = "$profile"
certificate = "pki/server.pem"
private_key = "pki/server.key"
max_connections = 16
max_request_bytes = 1024
max_response_bytes = 2048
hsts_max_age_seconds = 300
TOML
  if [[ "$profile" == mutual ]]; then
    echo 'client_ca = "pki/client-ca.pem"' >> "$work/$profile.toml"
  else
    printf 'upstream = "127.0.0.1:%s"\n' "$backend_port" >> "$work/$profile.toml"
  fi
}
config public "$public_port"
config mutual "$mutual_port"
"$bin" check --config "$work/public.toml" >/dev/null
"$bin" check --config "$work/mutual.toml" >/dev/null
cp "$work/public.toml" "$work/bad.toml"
echo 'client_ca = "pki/client-ca.pem"' >> "$work/bad.toml"
if "$bin" check --config "$work/bad.toml" >/dev/null 2>&1; then
  echo "FAIL: invalid profile accepted"; exit 1
fi
python3 "$root/examples/echo_backend.py" "$backend_port" >"$work/backend.log" 2>&1 & pids+=("$!")
python3 - "$backend_port" <<'PYWAIT'
import socket, sys, time
for _ in range(40):
    try:
        with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.5):
            break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("Test backend did not start")
PYWAIT
"$bin" serve --config "$work/public.toml" >"$work/public.log" 2>&1 & pids+=("$!")
"$bin" serve --config "$work/mutual.toml" >"$work/mutual.log" 2>&1 & pids+=("$!")

base=(curl --silent --show-error --noproxy '*' --connect-timeout 2 --max-time 15
      --http1.1 --cacert "$work/pki/server-ca.pem")
pub="https://localhost:$public_port"
mut="https://localhost:$mutual_port"
identity=(--cert "$work/pki/client.pem" --key "$work/pki/client.key")
for _ in {1..40}; do
  if "${base[@]}" --fail "$pub/_https_plus/health" >/dev/null 2>&1 &&
     "${base[@]}" "${identity[@]}" --fail "$mut/_https_plus/health" >/dev/null 2>&1; then break; fi
  sleep 0.25
done
fail() { echo "FAIL: $*" >&2; cat "$work/"*.log >&2; exit 1; }
expect_status() {
  local expected="$1"; shift
  local actual
  actual=$("${base[@]}" -o "$work/body" -D "$work/headers" -w '%{http_code}' "$@") || fail "curl $expected"
  [[ "$actual" == "$expected" ]] || fail "expected $expected, got $actual"
  echo "PASS HTTP $expected"
}
expect_failure() {
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then fail "$name unexpectedly succeeded"; fi
  echo "PASS $name rejected"
}

expect_status 200 "$pub/_https_plus/policy"
grep -qi '^strict-transport-security: max-age=300' "$work/headers" || fail "HSTS missing"
grep -qi '^x-content-type-options: nosniff' "$work/headers" || fail "nosniff missing"
grep -qi '^referrer-policy: no-referrer' "$work/headers" || fail "referrer policy missing"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["profile"]=="public" and d["early_data"] is False' "$work/body"
"$bin" probe --connect "127.0.0.1:$public_port" --server-name localhost --authority "localhost:$public_port" --ca "$work/pki/server-ca.pem"
expect_failure "TLS 1.2" "${base[@]}" --tlsv1.2 --tls-max 1.2 "$pub/_https_plus/policy"
expect_failure "wrong server CA" curl --silent --noproxy '*' --max-time 5 --cacert "$work/pki/client-ca.pem" "$pub/_https_plus/health"
expect_failure "wrong hostname" "$bin" probe --connect "127.0.0.1:$public_port" --server-name wrong.example --authority "localhost:$public_port" --ca "$work/pki/server-ca.pem"
expect_status 421 -H "Host: wrong.example" "$pub/_https_plus/policy"
expect_status 405 -X TRACE "$pub/"
expect_status 405 -X POST "$pub/_https_plus/policy"
python3 -c 'import sys; sys.stdout.buffer.write(b"x"*2048)' > "$work/large"
expect_status 413 -H 'Expect:' --data-binary "@$work/large" "$pub/echo"
expect_status 200 -H 'X-Forwarded-For: 203.0.113.1' -H 'X-HTTPS-Plus-Identity: fake' \
  -H 'Connection: close, x-private-hop' -H 'X-Private-Hop: private' \
  --data-binary 'hello' "$pub/echo?a=1"
! grep -qi '^x-upstream-hop:' "$work/headers" || fail "upstream hop header leaked"
python3 - "$work/body" "localhost:$public_port" <<'PY'
import json, sys
d=json.load(open(sys.argv[1]))
assert d["path"] == "/echo?a=1" and d["body"] == "hello", d
assert d["forwarded_proto"] == "https" and d["forwarded_host"] == sys.argv[2], d
assert d["forwarded_for"] is None and d["injected_identity"] is None and d["hop"] is None, d
PY
expect_status 502 "$pub/oversize"
expect_failure "no client certificate" "${base[@]}" "$mut/_https_plus/health"
expect_failure "untrusted client certificate" "${base[@]}" --cert "$work/pki/rogue-client.pem" --key "$work/pki/rogue-client.key" "$mut/_https_plus/health"
expect_status 200 "${identity[@]}" "$mut/_https_plus/health"
"$bin" probe --connect "127.0.0.1:$mutual_port" --server-name localhost --authority "localhost:$mutual_port" --ca "$work/pki/server-ca.pem" --client-cert "$work/pki/client.pem" --client-key "$work/pki/client.key"
echo "All smoke assertions passed."
