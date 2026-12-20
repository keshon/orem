"""Linux isolation lab for two native UDP relays and Hysteria 2 over WireGuard.

Run as root with iproute2, wireguard-tools, OpenSSL and curl available. Pass
paths to the built OREM node and official Hysteria executables. All addresses,
processes and links belong to temporary network namespaces.
"""

import argparse
import contextlib
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ORIGIN = "198.18.44.2"
ENTRY = "198.18.41.2"
MIDDLE = "10.245.100.2"
EXIT = "10.245.100.3"
PORT = 18445


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, timeout=15, **kwargs).stdout.strip()


def in_namespace(namespace, *args):
    try:
        return run("ip", "netns", "exec", namespace, *args)
    except subprocess.CalledProcessError as error:
        if args[0] == "wg":
            print(f"WireGuard operation failed: {error.stderr.strip()}", file=sys.stderr)
        raise


def link(left, right, subnet):
    left_if = f"v{subnet}a"
    right_if = f"v{subnet}b"
    run("ip", "-n", left, "link", "add", left_if, "type", "veth", "peer", "name", right_if, "netns", right)
    for node, device, suffix in ((left, left_if, 1), (right, right_if, 2)):
        run("ip", "-n", node, "addr", "add", f"198.18.{subnet}.{suffix}/30", "dev", device)
        run("ip", "-n", node, "link", "set", device, "up")


def wireguard(directory, nodes):
    public = []
    for i, node in enumerate(nodes, 1):
        key = directory / f"wg-{i}.key"
        key.write_text(run("wg", "genkey") + "\n")
        key.chmod(0o600)
        public.append(run("wg", "pubkey", input=key.read_text()))
        run("ip", "-n", node, "link", "add", "wg0", "type", "wireguard")
        run("ip", "-n", node, "addr", "add", f"10.245.100.{i}/32", "dev", "wg0")
        in_namespace(node, "wg", "set", "wg0", "listen-port", "29546", "private-key", str(key))
        run("ip", "-n", node, "link", "set", "wg0", "mtu", "1360", "up")
    for source, target, endpoint in ((0, 1, "198.18.42.2"), (1, 0, "198.18.42.1"),
                                     (1, 2, "198.18.43.2"), (2, 1, "198.18.43.1")):
        address = f"10.245.100.{target + 1}/32"
        in_namespace(nodes[source], "wg", "set", "wg0", "peer", public[target],
                     "allowed-ips", address, "endpoint", f"{endpoint}:29546")
        run("ip", "-n", nodes[source], "route", "add", address, "dev", "wg0")


ORIGIN_SCRIPT = """
import http.server, socket, ssl, threading, sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'orem transport lab'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('198.18.44.2', 5353))
def echo():
    while True:
        data, peer = sock.recvfrom(65536)
        sock.sendto(data, peer)
threading.Thread(target=echo, daemon=True).start()
server = http.server.ThreadingHTTPServer(('198.18.44.2', 8443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"""


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def run_lab(node_binary, hysteria_binary):
    prefix = f"orem-{secrets.token_hex(4)}"
    client, entry, middle, exit_node, origin = (f"{prefix}-{name}" for name in ("client", "entry", "middle", "exit", "origin"))
    with tempfile.TemporaryDirectory(prefix="orem-wg-") as temp, contextlib.ExitStack() as stack:
        directory = Path(temp)
        for namespace in (client, entry, middle, exit_node, origin):
            run("ip", "netns", "add", namespace)
            stack.callback(run, "ip", "netns", "delete", namespace)
            run("ip", "-n", namespace, "link", "set", "lo", "up")
        for left, right, subnet in ((client, entry, 41), (entry, middle, 42), (middle, exit_node, 43), (exit_node, origin, 44)):
            link(left, right, subnet)
        wireguard(directory, (entry, middle, exit_node))
        cert, key = directory / "cert.pem", directory / "key.pem"
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=lab.example.com",
            "-addext", f"subjectAltName=DNS:lab.example.com,IP:{ORIGIN}", "-keyout", str(key), "-out", str(cert))
        password = secrets.token_hex(24)
        server_config = directory / "server.yaml"
        server_config.write_text(f"listen: {EXIT}:{PORT}\ntls:\n  cert: {cert}\n  key: {key}\nauth:\n  type: password\n  password: {password}\n")
        client_config = directory / "client.yaml"
        client_config.write_text(f"server: {ENTRY}:{PORT}\nauth: {password}\ntls:\n  sni: lab.example.com\n  ca: {cert}\nsocks5:\n  listen: 127.0.0.1:1080\nudpForwarding:\n  - listen: 127.0.0.1:5300\n    remote: {ORIGIN}:5353\n")

        def start(namespace, name, *args):
            log = stack.enter_context((directory / f"{name}.log").open("w"))
            process = subprocess.Popen(["ip", "netns", "exec", namespace, *args], stdout=log, stderr=log)
            stack.callback(stop, process)
            return process

        try:
            start(origin, "origin", sys.executable, "-c", ORIGIN_SCRIPT, str(cert), str(key))
            start(exit_node, "hysteria-server", str(hysteria_binary), "server", "-c", str(server_config))
            relay_args = ("-mode", "udp-transit")
            def start_middle(name):
                return start(middle, name, str(node_binary), *relay_args,
                             "-listen", f"{MIDDLE}:{PORT}", "-target", f"{EXIT}:{PORT}")

            def start_client(name):
                return start(client, name, str(hysteria_binary), "client", "-c", str(client_config))

            def https():
                return in_namespace(client, "curl", "--silent", "--show-error", "--fail", "--max-time", "3",
                                    "--cacert", str(cert), "--socks5-hostname", "127.0.0.1:1080", f"https://{ORIGIN}:8443/")

            def probe():
                deadline = time.monotonic() + 25
                while True:
                    try:
                        result = https()
                        if result != "orem transport lab":
                            raise RuntimeError(f"wrong origin response: {result!r}")
                        break
                    except subprocess.CalledProcessError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.25)
                in_namespace(client, sys.executable, "-c", "import os,socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4); p=os.urandom(1200); s.sendto(p,('127.0.0.1',5300)); assert s.recv(65536)==p")

            middle_process = start_middle("middle")
            start(entry, "entry", str(node_binary), *relay_args, "-listen", f"{ENTRY}:{PORT}", "-target", f"{MIDDLE}:{PORT}")
            client_process = start_client("hysteria-client")
            probe()
            stop(client_process)
            stop(middle_process)
            failed_client = start_client("hysteria-client-without-middle")
            try:
                for _ in range(3):
                    try:
                        https()
                    except subprocess.CalledProcessError:
                        time.sleep(0.3)
                        continue
                    raise RuntimeError("traffic bypassed the missing middle relay")
            finally:
                stop(failed_client)
            start_middle("middle-restored")
            start_client("hysteria-client-restored")
            probe()
            for namespace, count in ((entry, 1), (middle, 2), (exit_node, 1)):
                handshakes = in_namespace(namespace, "wg", "show", "wg0", "latest-handshakes").splitlines()
                if len(handshakes) != count or any(line.split()[-1] == "0" for line in handshakes):
                    raise RuntimeError("WireGuard peer did not complete a handshake")
            print("PASS: Hysteria 2 HTTPS and UDP through two OREM relays and both WireGuard links (MTU 1360), no bypass with middle offline, recovered after restart")
        except BaseException:
            for name in ("hysteria-client", "hysteria-server", "entry", "middle", "origin", "hysteria-client-without-middle", "middle-restored", "hysteria-client-restored"):
                log = directory / f"{name}.log"
                if log.exists():
                    print(f"{name}: {log.read_text()[-2500:]}", file=sys.stderr)
            raise


def interrupt(_signal, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--hysteria", type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("network namespace lab requires root")
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    run_lab(args.node.resolve(strict=True), args.hysteria.resolve(strict=True))
