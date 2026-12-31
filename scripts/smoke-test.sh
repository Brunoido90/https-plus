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
# PEM regression checks: the maintained parser must preserve certificate bundles
# and reject missing, empty, malformed, or mismatched credentials.
cat "$work/pki/server.pem" "$work/pki/server-ca.pem" > "$work/pki/server-chain.pem"
sed 's@pki/server.pem@pki/server-chain.pem@' "$work/public.toml" > "$work/chain.toml"
"$bin" check --config "$work/chain.toml" >/dev/null
echo "PASS certificate bundle accepted"
: > "$work/pki/empty.pem"
printf '%s\n' '-----BEGIN CERTIFICATE-----' '!!!' '-----END CERTIFICATE-----' > "$work/pki/malformed.pem"
printf '%s\n' '-----BEGIN PRIVATE KEY-----' '!!!' '-----END PRIVATE KEY-----' > "$work/pki/malformed-key.pem"
cat "$work/pki/server.pem" "$work/pki/malformed.pem" > "$work/pki/malformed-chain.pem"
reject_pem() {
  local name="$1" field="$2" replacement="$3"
  sed "s@pki/$field@pki/$replacement@" "$work/public.toml" > "$work/bad-pem.toml"
  if "$bin" check --config "$work/bad-pem.toml" >"$work/bad-pem.log" 2>&1; then
    echo "FAIL: $name unexpectedly accepted" >&2; exit 1
  fi
  echo "PASS $name rejected"
}
reject_pem "missing certificate" server.pem missing.pem
reject_pem "empty certificate" server.pem empty.pem
reject_pem "malformed certificate" server.pem malformed.pem
reject_pem "malformed trailing certificate" server.pem malformed-chain.pem
reject_pem "missing key" server.key missing.key
reject_pem "empty key" server.key empty.pem
reject_pem "certificate instead of key" server.key server.pem
reject_pem "malformed key" server.key malformed-key.pem
reject_pem "mismatched key" server.key client.key
sed 's@pki/client-ca.pem@pki/empty.pem@' "$work/mutual.toml" > "$work/bad-ca.toml"
if "$bin" check --config "$work/bad-ca.toml" >/dev/null 2>&1; then
  echo "FAIL: empty mutual client CA accepted" >&2; exit 1
fi
echo "PASS empty mutual client CA rejected"
cp "$work/public.toml" "$work/bad.toml"
echo 'client_ca = "pki/client-ca.pem"' >> "$work/bad.toml"
if "$bin" check --config "$work/bad.toml" >/dev/null 2>&1; then
  echo "FAIL: invalid profile accepted"; exit 1
fi
start_backend() {
python3 "$root/examples/echo_backend.py" "$backend_port" >>"$work/backend.log" 2>&1 &
backend_pid=$!
pids+=("$backend_pid")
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
}
start_backend
"$bin" serve --config "$work/public.toml" >"$work/public.log" 2>&1 &
public_pid=$!
pids+=("$public_pid")
"$bin" serve --config "$work/mutual.toml" >"$work/mutual.log" 2>&1 &
mutual_pid=$!
pids+=("$mutual_pid")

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
"$bin" probe --connect "127.0.0.1:$public_port" --server-name localhost --authority "localhost:$public_port" --ca "$work/pki/server-ca.pem" | tee "$work/public-probe.json"
python3 - "$work/public-probe.json" <<'PYGROUP'
import json, sys
observed = json.load(open(sys.argv[1]))["observed"]
assert observed["key_exchange_group"] == "X25519MLKEM768", observed
print("PASS verified hybrid key exchange", observed["key_exchange_group"])
PYGROUP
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
# Explicit classical-only group, with TLS 1.3 and normal certificate validation retained.
expect_status 200 --curves X25519 --tlsv1.3 --tls-max 1.3 "$pub/_https_plus/health"
expect_status 200 --curves X25519 --tlsv1.3 --tls-max 1.3 "${identity[@]}" "$mut/_https_plus/health"
"$bin" probe --connect "127.0.0.1:$mutual_port" --server-name localhost --authority "localhost:$mutual_port" --ca "$work/pki/server-ca.pem" --client-cert "$work/pki/client.pem" --client-key "$work/pki/client.key" | tee "$work/mutual-probe.json"
python3 - "$work/mutual-probe.json" <<'PYGROUP'
import json, sys
observed = json.load(open(sys.argv[1]))["observed"]
assert observed["key_exchange_group"] == "X25519MLKEM768", observed
print("PASS verified hybrid key exchange", observed["key_exchange_group"])
PYGROUP
# Bounded loopback load and compatibility check. No external targets.
python3 - "$work/pki" "$public_port" "$mutual_port" "$public_pid" "$mutual_pid" "${HTTPS_PLUS_SOAK_SECONDS:-0}" <<'PYLOAD'
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
from pathlib import Path
import json, math, platform, ssl, sys, time

pki = Path(sys.argv[1])
soak_seconds = int(sys.argv[6])
if not 0 <= soak_seconds <= 1800:
    raise SystemExit("HTTPS_PLUS_SOAK_SECONDS must be between 0 and 1800 per profile")

def resource_sample(pid):
    proc = Path(f'/proc/{pid}')
    if not Path('/proc/self/status').exists():
        return {}
    status = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines() if ':' in line)
    return {'rss_kib': int(status['VmRSS'].split()[0]), 'open_fds': len(list((proc / 'fd').iterdir()))}

print('Client:', platform.python_version(), ssl.OPENSSL_VERSION, flush=True)
for profile, port, pid in zip(('public', 'mutual'), map(int, sys.argv[2:4]), map(int, sys.argv[4:6])):
    ctx = ssl.create_default_context(cafile=str(pki / 'server-ca.pem'))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(['http/1.1'])
    if profile == 'mutual':
        ctx.load_cert_chain(pki / 'client.pem', pki / 'client.key')

    def request(i):
        start = time.monotonic()
        conn = HTTPSConnection('localhost', port, context=ctx, timeout=10)
        try:
            conn.connect()
            if conn.sock.version() != 'TLSv1.3':
                raise RuntimeError('Unexpected TLS version')
            echo = profile == 'public' and i % 4 == 3
            path = '/echo' if echo else '/_https_plus/policy'
            payload = f'item-{i}' if echo else None
            conn.request('POST' if echo else 'GET', path, body=payload,
                         headers={'Host': f'localhost:{port}', 'Connection': 'close'})
            response = conn.getresponse()
            if response.status != 200 or response.version != 11:
                raise RuntimeError((profile, i, response.status, response.version))
            data = json.loads(response.read())
            if echo:
                if data['body'] != payload or data['forwarded_proto'] != 'https':
                    raise RuntimeError('Backend response mismatch')
            elif data['profile'] != profile or data['early_data'] is not False:
                raise RuntimeError('Policy mismatch')
            return (time.monotonic() - start) * 1000
        finally:
            conn.close()

    for workers in (1, 4, 8, 4, 1):
        count = workers * 20
        begin = time.monotonic()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            times = sorted(pool.map(request, range(count)))
        elapsed = time.monotonic() - begin
        print(json.dumps(dict(profile=profile, concurrency=workers, passed=count,
            requests_per_second=round(count / elapsed, 1),
            p50_ms=round(times[math.ceil(count * .50)-1], 2),
            p95_ms=round(times[math.ceil(count * .95)-1], 2),
            max_ms=round(times[-1], 2))), flush=True)
    if soak_seconds:
        start = time.monotonic()
        count = 0
        print(json.dumps(dict(profile=profile, phase='soak_start', **resource_sample(pid))), flush=True)
        with ThreadPoolExecutor(max_workers=4) as pool:
            while time.monotonic() - start < soak_seconds:
                batch = sorted(pool.map(request, range(count, count + 40)))
                count += len(batch)
                print(json.dumps(dict(profile=profile, phase='soak_batch', passed=count,
                    elapsed_s=round(time.monotonic() - start, 2),
                    p95_ms=round(batch[math.ceil(len(batch) * .95)-1], 2),
                    max_ms=round(batch[-1], 2), **resource_sample(pid))), flush=True)
                # Bound offered load and log volume on shared runners.
                time.sleep(1)
        print(json.dumps(dict(profile=profile, phase='soak_end', passed=count,
            elapsed_s=round(time.monotonic() - start, 2), **resource_sample(pid))), flush=True)
    request(0)
    print('PASS recovery:', profile, flush=True)
PYLOAD

# Gateway liveness is distinct from backend availability; exercise failure and recovery.
kill "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
pids=("$public_pid" "$mutual_pid")
expect_status 200 "$pub/_https_plus/health"
expect_status 502 "$pub/echo"
start_backend
expect_status 200 "$pub/echo"
python3 - "$work/body" <<'PYRECOVERY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data["path"] == "/echo" and data["forwarded_proto"] == "https", data
PYRECOVERY
grep -q 'upstream request failed' "$work/public.log" || fail "missing upstream failure event"
grep -q 'upstream request completed' "$work/public.log" || fail "missing upstream success event"
echo "All smoke assertions passed."
