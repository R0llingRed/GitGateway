#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${UBUNTU_IMAGE:-ubuntu:24.04}"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker not found in PATH" >&2
  exit 1
fi
if ! command -v go >/dev/null 2>&1; then
  echo "error: go not found in PATH" >&2
  exit 1
fi

DOCKER_ARCH="$(docker info --format '{{.Architecture}}')"
case "${LINUX_ARCH:-$DOCKER_ARCH}" in
  aarch64|arm64)
    GOARCH="arm64"
    ;;
  x86_64|amd64)
    GOARCH="amd64"
    ;;
  *)
    echo "error: unsupported Linux architecture: ${LINUX_ARCH:-$DOCKER_ARCH}" >&2
    exit 1
    ;;
esac

TMP_DIR="$(mktemp -d -t gitgw-linux-verify.XXXXXX)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "==> Cross-compiling Linux ($GOARCH) gitgw and Go test binaries into $TMP_DIR"
(
  cd "$REPO_ROOT"
  CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -o "$TMP_DIR/gitgw" ./cmd/gitgw
  if [ "$GOARCH" != "amd64" ]; then
    echo "==> Checking linux/amd64 cross-compile sanity"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /dev/null ./cmd/gitgw
  fi
  for pkg in api audit ca dlp e2e gitpack proxy store; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go test -c -o "$TMP_DIR/test_$pkg" "./internal/$pkg"
  done
)

cat > "$TMP_DIR/run_in_container.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends python3 git ca-certificates openssl procps >/dev/null

echo "==> Container Environment"
. /etc/os-release
echo "OS: $PRETTY_NAME"
echo "Kernel: $(uname -a)"
echo "Python: $(python3 --version)"
echo "OpenSSL: $(openssl version)"
echo "Git: $(git --version)"
ls -la /usr/lib/*/libcrypto.so* 2>/dev/null || true

rm -rf /work
mkdir -p /work/bin
tar -C /src --exclude='.git' --exclude='./bin' --exclude='bin' -cf - . | tar -C /work -xf -
cp /linux-bin/gitgw /work/bin/gitgw
chmod +x /work/bin/gitgw

if ! id ubuntu >/dev/null 2>&1; then
  useradd -m -s /bin/bash ubuntu
fi
chown -R ubuntu:ubuntu /work

su -s /bin/bash ubuntu -c '
set -euo pipefail

echo "==> Phase A: Linux select.epoll() + OpenSSL 3 aes-256-gcm sanity check"
PYTHONPATH=/work/shadowsocks-python python3 - << "PY"
from shadowsocks import cryptor, eventloop

loop = eventloop.EventLoop()
impl_name = type(loop._impl).__name__
print("EventLoop impl:", impl_name)
assert impl_name == "epoll", f"expected epoll, got {impl_name}"
del loop

enc = cryptor.Cryptor(b"test-pass", "aes-256-gcm")
dec = cryptor.Cryptor(b"test-pass", "aes-256-gcm")
sample = b"GitGateway-Ubuntu2404-AES-256-GCM-Test" * 16
ct = enc.encrypt(sample)
pt = dec.decrypt(ct)
assert pt == sample, "aes-256-gcm decrypt mismatch"
print("aes-256-gcm roundtrip OK, bytes:", len(pt))
PY

echo "==> Phase B: Shadowsocks-Python linkage unit & E2E tests"
PYTHONPATH=/work/shadowsocks-python python3 -m unittest discover -s /work/shadowsocks-python/tests -p "test_gitgateway*.py" -v

echo "==> Phase C: Linux workers=2 (os.fork) concurrency + /proc/<pid>/fd leak & shutdown check"
PYTHONPATH=/work/shadowsocks-python python3 - << "PY"
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SS_ROOT = "/work/shadowsocks-python"

def free_tcp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p

def find_non_loopback_ip():
    for target in ("172.16.0.1", "192.168.0.1", "10.0.0.1", "192.0.2.1"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((target, 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127.") and not ip.startswith("198.18."):
                return ip
        except Exception:
            pass
        finally:
            s.close()
    raise RuntimeError("failed to find non-loopback IPv4 inside container")

def child_pids_of(ppid):
    pids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/stat", "r") as f:
                data = f.read()
            rparen = data.rfind(")")
            fields = data[rparen + 2:].split()
            if int(fields[1]) == ppid:
                pids.append(pid)
        except Exception:
            pass
    return sorted(pids)

def fd_count(pid):
    return len(os.listdir(f"/proc/{pid}/fd"))

non_loopback_ip = find_non_loopback_ip()
print("Container non-loopback IP:", non_loopback_ip)

class _FastHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True

class _OkHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("LINUX_WORKER_OK_" + self.path).encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        pass

http_srv = _FastHTTPServer((non_loopback_ip, 0), _OkHandler)
http_port = http_srv.server_address[1]
http_thr = threading.Thread(target=http_srv.serve_forever, daemon=True)
http_thr.start()

silent_gw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
silent_gw.bind(("127.0.0.1", 0))
silent_gw.listen(64)
silent_gw_port = silent_gw.getsockname()[1]

stop_accept = threading.Event()
accepted_conns = []
def accept_silently():
    silent_gw.settimeout(0.2)
    while not stop_accept.is_set():
        try:
            c, _ = silent_gw.accept()
            accepted_conns.append(c)
        except socket.timeout:
            continue
        except OSError:
            break

accept_thr = threading.Thread(target=accept_silently, daemon=True)
accept_thr.start()

tmp = tempfile.mkdtemp(prefix="ss-workers-check-")
ss_srv = None
ss_loc = None
try:
    ss_port = free_tcp_port()
    loc_port = free_tcp_port()
    srv_cfg = os.path.join(tmp, "ss-srv.json")
    loc_cfg = os.path.join(tmp, "ss-loc.json")
    with open(srv_cfg, "w") as f:
        json.dump({
            "server": "127.0.0.1",
            "method": "aes-256-gcm",
            "timeout": 120,
            "workers": 2,
            "port_password": {str(ss_port): "worker-pass-1"},
            "port_users": {str(ss_port): "zhangsan"},
            "gitgateway": {
                "proxy": f"127.0.0.1:{silent_gw_port}",
                "node_id": "ss-linux-workers",
                "https_hosts": ["github.com"],
            },
        }, f)
    with open(loc_cfg, "w") as f:
        json.dump({
            "server": "127.0.0.1",
            "server_port": ss_port,
            "local_address": "127.0.0.1",
            "local_port": loc_port,
            "password": "worker-pass-1",
            "method": "aes-256-gcm",
            "timeout": 120,
        }, f)

    env = dict(os.environ)
    env["PYTHONPATH"] = SS_ROOT
    ss_srv = subprocess.Popen(
        [sys.executable, os.path.join(SS_ROOT, "shadowsocks", "server.py"), "-c", srv_cfg],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    ss_loc = subprocess.Popen(
        [sys.executable, os.path.join(SS_ROOT, "shadowsocks", "local.py"), "-c", loc_cfg],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    for p in (ss_port, loc_port):
        deadline = time.monotonic() + 5.0
        ok = False
        while time.monotonic() < deadline:
            try:
                c = socket.create_connection(("127.0.0.1", p), timeout=0.5)
                c.close()
                ok = True
                break
            except Exception:
                time.sleep(0.05)
        assert ok, f"port {p} failed to open"

    deadline = time.monotonic() + 3.0
    worker_pids = []
    while time.monotonic() < deadline:
        worker_pids = child_pids_of(ss_srv.pid)
        if len(worker_pids) == 2:
            break
        time.sleep(0.05)
    assert len(worker_pids) == 2, f"expected 2 ssserver workers, got {worker_pids}"
    baseline_fds = {pid: fd_count(pid) for pid in worker_pids}
    print("Baseline worker PIDs & FDs:", baseline_fds)

    norm_errors = []
    hang_errors = []
    hang_timings = [None] * 10

    def run_normal(i):
        s = None
        try:
            s = socket.create_connection(("127.0.0.1", loc_port), timeout=5)
            s.sendall(b"\x05\x01\x00")
            assert s.recv(2) == b"\x05\x00"
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(non_loopback_ip) + struct.pack(">H", http_port))
            assert s.recv(10)[:2] == b"\x05\x00"
            s.sendall(f"GET /w/{i} HTTP/1.1\r\nHost: {non_loopback_ip}\r\nConnection: close\r\n\r\n".encode("ascii"))
            chunks = []
            while True:
                d = s.recv(4096)
                if not d:
                    break
                chunks.append(d)
            body = b"".join(chunks)
            assert b"200 OK" in body and f"LINUX_WORKER_OK_/w/{i}".encode("ascii") in body, f"bad resp {body!r}"
        except Exception as e:
            norm_errors.append(repr(e))
        finally:
            if s:
                s.close()

    def run_hang(i):
        t0 = time.monotonic()
        s = None
        try:
            s = socket.create_connection(("127.0.0.1", loc_port), timeout=9)
            s.sendall(b"\x05\x01\x00")
            assert s.recv(2) == b"\x05\x00"
            host = b"github.com"
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack(">H", 443))
            assert s.recv(10)[:2] == b"\x05\x00"
            s.sendall(b"\x16\x03\x01\x00\x05hello")
            s.settimeout(9.0)
            eof = s.recv(64)
            assert eof == b"", f"expected EOF, got {eof!r}"
            hang_timings[i] = time.monotonic() - t0
        except Exception as e:
            hang_errors.append(repr(e))
        finally:
            if s:
                s.close()

    threads = [threading.Thread(target=run_normal, args=(i,)) for i in range(30)] + \
              [threading.Thread(target=run_hang, args=(i,)) for i in range(10)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=12)

    assert not norm_errors, f"normal HTTP errors: {norm_errors}"
    assert not hang_errors, f"hanging conn errors: {hang_errors}"
    print("30 normal HTTP requests succeeded; 10 hanging timings (s):", [round(x, 3) if x is not None else None for x in hang_timings])
    for i, elapsed in enumerate(hang_timings):
        assert elapsed is not None and 4.5 <= elapsed <= 6.5, f"conn {i} timing out of range: {elapsed}"

    for c in accepted_conns:
        try:
            c.close()
        except Exception:
            pass
    accepted_conns.clear()
    time.sleep(1.5)

    post_fds = {pid: fd_count(pid) for pid in worker_pids}
    print("Post-burst worker PIDs & FDs:", post_fds)
    for pid in worker_pids:
        assert post_fds[pid] <= baseline_fds[pid] + 2, f"FD leak on pid {pid}: baseline={baseline_fds[pid]} post={post_fds[pid]}"

    os.kill(ss_srv.pid, signal.SIGTERM)
    ret = ss_srv.wait(timeout=5)
    assert ret == 0, f"expected ssserver master clean exit 0, got {ret}"
    wait_exit = time.monotonic() + 3.0
    alive = []
    while time.monotonic() < wait_exit:
        alive = [pid for pid in worker_pids if os.path.exists(f"/proc/{pid}")]
        if not alive:
            break
        time.sleep(0.05)
    assert not alive, f"worker pids still alive after SIGTERM: {alive}"
    print("SIGTERM clean shutdown verified for master and all workers")
finally:
    stop_accept.set()
    for c in accepted_conns:
        try:
            c.close()
        except Exception:
            pass
    silent_gw.close()
    http_srv.shutdown()
    http_srv.server_close()
    for proc in (ss_loc, ss_srv):
        if proc is not None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            if proc.stdout is not None:
                proc.stdout.close()
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)
PY

echo "==> Phase D: Linux native Go test binaries"
for pkg in api audit ca dlp e2e gitpack proxy store; do
  echo "--- running /linux-bin/test_$pkg ---"
  if [ "$pkg" = "e2e" ]; then
    # TestGitGatewayEndToEnd shells out to "go build" for Tier-B shims; ubuntu runtime container has no Go toolchain.
    (cd "/work/internal/$pkg" && "/linux-bin/test_$pkg" -test.v -test.count=1 -test.run "^TestShadowsocksGitGateway")
  else
    (cd "/work/internal/$pkg" && "/linux-bin/test_$pkg" -test.v -test.count=1)
  fi
done
'
EOF
chmod +x "$TMP_DIR/run_in_container.sh"

echo "==> Running Ubuntu 24.04 container verification ($IMAGE)"
docker run --rm \
  -v "$REPO_ROOT:/src:ro" \
  -v "$TMP_DIR:/linux-bin:ro" \
  "$IMAGE" \
  bash /linux-bin/run_in_container.sh
