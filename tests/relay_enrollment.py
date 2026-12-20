#!/usr/bin/env python3
"""Enroll and publish relays while Caddy and existing HTTPS/UoT streams stay up."""

import argparse
import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

from ctl_fixture import prepare_ctl
from live_accounts import ROOT, Proxy, caddy_config, credentials, https_stream


def fixture_caddy(auth, direct, origin, udp, panel, issuer, private):
    config = caddy_config(auth, direct, origin, udp, panel)
    config = config.replace("admin off", f"""admin off
default_sni 127.0.0.1
servers 127.0.0.1:{private} {{
    protocols h1 h2
    listener_wrappers {{
        proxy_protocol {{
            fallback_policy require
        }}
        tls
    }}
}}""", 1)
    config = config.replace("respond \"blog\"", f"""handle /relay-enroll {{
    reverse_proxy 127.0.0.1:{issuer} {{
        rewrite /enroll
    }}
}}
handle /relay-renew {{
    reverse_proxy 127.0.0.1:{issuer} {{
        rewrite /renew
    }}
}}
respond "blog" """, 1)
    return config + f"""
https://:{private}, https://127.0.0.1:{private} {{
    tls internal
    import naive_connect enrolled:{{remote_host}}
    handle /.well-known/naive-relay-ready {{
        reverse_proxy 127.0.0.1:{auth} {{
            rewrite /relay-ready
            header_up X-Naive-Ingress enrolled:{{remote_host}}
        }}
    }}
    respond "blog"
}}
"""


def issue_fixture_ca(directory, openssl, prefix=""):
    def run(*args):
        subprocess.run([openssl, *args], cwd=directory, check=True, capture_output=True)

    run("req", "-new", "-x509", "-newkey", "ed25519", "-nodes", "-subj", "/CN=relay test CA",
        "-keyout", prefix + "ca.key", "-out", prefix + "ca.pem", "-days", "120",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    if prefix:
        return
    run("req", "-new", "-newkey", "ed25519", "-nodes", "-subj", "/CN=gateway.test",
        "-keyout", "gateway.key", "-out", "gateway.csr", "-addext", "subjectAltName=DNS:gateway.test",
        "-addext", "extendedKeyUsage=serverAuth")
    run("x509", "-req", "-in", "gateway.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-set_serial", "1", "-days", "1", "-copy_extensions", "copy", "-out", "gateway.pem")


def reserve_ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def wait_for_port(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.1):
                return
        except OSError:
            time.sleep(.05)
    raise RuntimeError(f"listener on {port} did not start")


def exercise(directory, args, start, udp):
    direct, origin, uot, auth, panel, issuer, private, gateway, first, second, third = reserve_ports(11)
    state = directory / ".state/relay-enrollment"
    local_ca = directory / "data/caddy/pki/authorities/local/root.crt"
    address = lambda port: f"127.0.0.1:{port}"
    enrollment_url = f"https://{address(direct)}/relay-enroll"
    issue_fixture_ca(directory, args.openssl)
    config = fixture_caddy(auth, direct, origin, uot, panel, issuer, private)
    (directory / "Caddyfile").write_text(config)
    relay_settings = json.loads((ROOT / "deploy/exit/uot/config.json").read_text())
    relay_settings["inbounds"][0].update(listen="127.0.0.1", listen_port=uot)
    (directory / "uot.json").write_text(json.dumps(relay_settings))
    start([args.authorizer, "-listen", address(auth), "-enrollment-state", state], "auth")
    start([args.sing_box, "run", "-c", "uot.json"], "uot")
    rotation = directory / "rotation"
    observations = directory / "observations"
    rotation.mkdir()
    observations.mkdir()
    active_signer = directory / "active.pem"
    signer = start([args.relay, "-mode", "issuer", "-listen", address(issuer), "-state", state,
           "-cert", "ca.pem", "-key", "ca.key", "-active-signer", active_signer,
           "-rotation-state", rotation, "-certificate-lifetime", "2160h"], "issuer")
    gateway_dir = directory / "gateway-identity"
    gateway_dir.mkdir()
    gateway_cert = directory / "gateway.pem"
    gateway_key = directory / "gateway.key"
    gateway_cert.rename(gateway_dir / gateway_cert.name)
    gateway_key.rename(gateway_dir / gateway_key.name)
    gateway_cert = gateway_dir / gateway_cert.name
    gateway_key = gateway_dir / gateway_key.name
    gateway_ca = gateway_dir / "ca.pem"
    gateway_ca.write_bytes((directory / "ca.pem").read_bytes())
    receiver = start([args.relay, "-mode", "gateway", "-listen", address(gateway), "-target", address(private),
           "-state", state, "-cert", gateway_cert, "-key", gateway_key, "-ca", gateway_ca,
           "-relay-observations", observations,
           "-tls-reload-interval", "1s"], "gateway")
    caddy = start([args.caddy, "run", "--config", "Caddyfile", "--adapter", "caddyfile"], "caddy")
    start([args.panel, "-shell", args.shell, "-port", str(panel), "-relay-enrollment-url", enrollment_url,
           "-relay-gateway", address(gateway), "-relay-gateway-name", "gateway.test",
           "-relay-image", "route-relay:proof", "-relay-probe-ca", local_ca], "panel")
    for port in (direct, issuer, gateway, panel):
        wait_for_port(port)
    # Caddy can accept TCP before its internal CA has issued the leaf.
    deadline = time.monotonic() + 10
    while True:
        try:
            tls_context = ssl.create_default_context(cafile=str(local_ca))
            with socket.create_connection(("127.0.0.1", direct), timeout=1) as tcp:
                with tls_context.wrap_socket(tcp, server_hostname="127.0.0.1"):
                    break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)

    cookie = ""

    def api(path, body=None, method="POST"):
        headers = {"Content-Type": "application/json", "Cookie": cookie}
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", panel, timeout=35)) as conn:
            conn.request(method, path, body if body is not None else "{}", headers)
            response = conn.getresponse()
            return response.status, response.read(), response.getheader("Set-Cookie")

    status, _, value = api("/session")
    assert status == 204
    cookie = value.split(";", 1)[0]
    account = credentials(directory)["default"]

    def create(route, port):
        return api("/setup/routes", json.dumps({
            "action": "create", "id": route, "label": route, "hops": [address(port)],
        }))

    def enroll(route, port):
        assert create(route, port)[0] == 409, "Unenrolled route was published"
        status, response, _ = api("/setup/relay-invitations/" + route)
        assert status == 200, response
        token = json.loads(response)["token"]
        private_dir = directory / route
        cmd = [args.relay, "-mode", "enroll", "-route", route, "-state", private_dir,
               "-enrollment-url", enrollment_url, "-enrollment-ca", local_ca]
        result = subprocess.run(cmd, input=token.encode(), cwd=directory, capture_output=True, timeout=20)
        assert result.returncode == 0, result.stderr.decode(errors="replace")
        cmd[cmd.index(private_dir)] = directory / (route + "-replay")
        replay = subprocess.run(cmd, input=token.encode(), cwd=directory, capture_output=True, timeout=20)
        assert replay.returncode != 0 and b"HTTP 403" in replay.stderr, replay.stderr
        identity = private_dir / "entry"
        start([args.relay, "-mode", "entry", "-listen", address(port), "-target", address(gateway),
               "-route", route, "-server-name", "gateway.test", "-ca", identity / "ca.pem",
               "-cert", identity / "entry.pem", "-key", identity / "entry.key",
               "-renewal-url", f"https://{address(direct)}/relay-renew", "-enrollment-ca", local_ca,
               "-renew-interval", "1s", "-tls-reload-interval", "1s"], route)
        wait_for_port(port)
        pending = Proxy(port)
        try:
            pending.open(address(origin), account, accepted=False)
        finally:
            pending.socket.close()
        status, response, _ = create(route, port)
        assert status == 204, response
        return identity

    def udp_roundtrip(proxy, stream, value):
        proxy.send(stream, struct.pack("!H", len(value)) + value)
        size = struct.unpack("!H", proxy.read(stream, 2))[0]
        assert proxy.read(stream, size) == value

    def tunnels(port, resources):
        proxy = Proxy(port)
        resources.callback(proxy.socket.close)
        https = https_stream(proxy, proxy.open(address(origin), account), origin)
        stream = proxy.open("sp.v2.udp-over-tcp.arpa:0", account)
        proxy.send(stream, b"\x01\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp))
        https()
        udp_roundtrip(proxy, stream, b"before")
        return proxy, https, stream

    first_identity = enroll("first", first)
    with contextlib.ExitStack() as resources:
        active = [tunnels(port, resources) for port in (direct, first)]
        original_cert = (first_identity / "entry.pem").read_bytes()
        original_key = (first_identity / "entry.key").read_bytes()
        (first_identity / "renew-now").write_text("fixture-renewal")
        second_identity = enroll("second", second)
        for _ in range(60):
            if (first_identity / "entry.pem").read_bytes() != original_cert:
                break
            time.sleep(.1)
        else:
            raise AssertionError("entry did not renew its certificate")
        assert (first_identity / "entry.key").read_bytes() == original_key
        third_identity = enroll("third", third)
        active.extend(tunnels(port, resources) for port in (second, third))
        old_root = gateway_ca.read_bytes()
        start([args.relay, "-mode", "gateway-renewal", "-cert", gateway_cert, "-key", gateway_key,
               "-signer-cert", "ca.pem", "-signer-key", "ca.key", "-active-signer", active_signer,
               "-server-name", "gateway.test", "-certificate-lifetime", "2160h", "-state", state,
               "-relay-observations", observations, "-rotation-state", rotation,
               "-gateway-check-interval", "500ms", "-rotation-overlap", "3s"], "rotation")
        for _ in range(250):
            current_root = gateway_ca.read_bytes()
            if (active_signer.exists() and current_root != old_root and
                    not (directory / "rotation-next.pem").exists() and
                    all((identity / "ca.pem").read_bytes() == current_root
                        for identity in (first_identity, second_identity, third_identity))):
                break
            time.sleep(.1)
        else:
            raise AssertionError("automatic CA rotation did not converge")
        assert current_root.count(b"BEGIN CERTIFICATE") == 1
        assert signer.poll() is None, "issuer restarted during rotation"
        for port in (direct, first, second, third):
            tunnels(port, resources)
        for proxy, https, stream in active:
            https()
            udp_roundtrip(proxy, stream, b"after")
        assert caddy.poll() is None and receiver.poll() is None and (directory / "Caddyfile").read_text() == config

    context = ssl.create_default_context(cafile=str(first_identity / "ca.pem"))
    context.load_cert_chain(first_identity / "entry.pem", first_identity / "entry.key")
    with socket.create_connection(("127.0.0.1", gateway), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname="gateway.test") as front:
            front.sendall(b"\x06second")
            assert front.recv(1) == b"", "A certificate for first entered second"

    csr = subprocess.check_output([args.openssl, "req", "-new", "-key", first_identity / "entry.key",
                                   "-subj", "/CN=second:" + str(int(time.time())), "-outform", "DER"])
    with contextlib.closing(http.client.HTTPSConnection("127.0.0.1", direct,
                            context=ssl.create_default_context(cafile=str(local_ca)), timeout=5)) as conn:
        body = json.dumps({"route": "second", "csr": base64.b64encode(csr).decode()})
        conn.request("POST", "/relay-renew", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        assert response.status == 403, "First route key could renew second route"
        response.read()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("caddy", "sing-box", "authorizer", "panel", "relay", "openssl"):
        parser.add_argument("--" + name, required=True, type=lambda p: Path(p).resolve())
    parser.add_argument("--shell", default="sh")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        directory = Path(temp)
        (directory / ".env").write_text("NAIVE_DOMAIN=proxy.example.com\nACME_EMAIL=admin@example.com\n")
        shutil.copy(ROOT / "ctl", directory)
        shutil.copytree(ROOT / "lib", directory / "lib")
        prepare_ctl(ROOT, directory)
        subprocess.run([args.shell, "ctl", "generate"], cwd=directory, check=True, capture_output=True)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(.1)
        stop = threading.Event()
        processes = []

        def echo():
            while not stop.is_set():
                try:
                    message, peer = udp.recvfrom(65536)
                except TimeoutError:
                    continue
                udp.sendto(message, peer)

        def start(command, name):
            log = directory / (name + ".log")
            env = {**os.environ, "XDG_DATA_HOME": str(directory / "data"), "XDG_CONFIG_HOME": str(directory / "config")}
            with log.open("wb") as output:
                child = subprocess.Popen(command, cwd=directory, env=env, stdout=output, stderr=subprocess.STDOUT)
            processes.append((child, log))
            return child

        worker = threading.Thread(target=echo)
        worker.start()
        try:
            exercise(directory, args, start, udp.getsockname()[1])
        except Exception:
            for _, log in processes:
                print(log.read_text(errors="replace")[-8000:])
            raise
        finally:
            for child, _ in reversed(processes):
                child.terminate()
                child.wait(timeout=10)
            stop.set()
            worker.join()
    print("PASS: three-relay automatic CA rotation, HTTPS/UoT continuity, token replay and wrong-route identity rejection")


if __name__ == "__main__":
    main()
