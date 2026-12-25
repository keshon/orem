"""Check live account changes through direct and TLS-passthrough HTTP/2 paths."""

import argparse
import base64
import hashlib
import collections
import contextlib
import select
import socketserver
import uuid
from urllib.parse import unquote, urlsplit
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

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded, StreamReset


from ctl_fixture import prepare_ctl

ROOT = Path(__file__).resolve().parents[1]


def destinations(links):
    return [(link.decode() if isinstance(link, bytes) else link).split("#", 1)[0] for link in links]


def tls_context(alpn):
    ctx = ssl._create_unverified_context()  # The fixtures use Caddy's local CA.
    ctx.set_alpn_protocols([alpn])
    return ctx


class Proxy:
    def __init__(self, port, ca=None):
        context = tls_context("h2") if ca is None else ssl.create_default_context(cafile=str(ca))
        context.set_alpn_protocols(["h2"])
        with contextlib.ExitStack() as cleanup:
            tcp = socket.create_connection(("127.0.0.1", port), timeout=5)
            cleanup.callback(tcp.close)
            self.socket = context.wrap_socket(tcp, server_hostname="127.0.0.1")
            cleanup.callback(self.socket.close)
            assert self.socket.selected_alpn_protocol() == "h2"
            self.h2 = H2Connection(config=H2Configuration(header_encoding="utf-8"))
            self.headers = {}
            self.data = collections.defaultdict(bytearray)
            self.ended = set()
            self.h2.initiate_connection()
            self.flush()
            cleanup.pop_all()

    def flush(self):
        self.socket.sendall(self.h2.data_to_send())

    def receive(self):
        payload = self.socket.recv(65536)
        assert payload, "Caddy closed the original HTTP/2 connection"
        for event in self.h2.receive_data(payload):
            if isinstance(event, ResponseReceived):
                self.headers[event.stream_id] = dict(event.headers)
            elif isinstance(event, DataReceived):
                self.data[event.stream_id].extend(event.data)
                self.h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, (StreamEnded, StreamReset)):
                self.ended.add(event.stream_id)
        self.flush()

    def open(self, target, credentials, accepted=True, spoof=False, claimed_route=None):
        stream = self.h2.get_next_available_stream_id()
        auth = base64.b64encode(credentials.encode()).decode()
        headers = [
            (":method", "CONNECT"), (":authority", target),
            ("authorization" if spoof else "proxy-authorization", "Basic " + auth),
        ]
        if claimed_route is not None:
            headers.append(("x-naive-ingress", claimed_route))
        self.h2.send_headers(stream, headers)
        self.flush()
        while stream not in self.headers and stream not in self.ended:
            self.receive()
        response = self.headers.get(stream, {})
        if accepted:
            assert response.get(":status") == "200" and "padding" in response, response
        else:
            # Probe resistance can return the public fallback page instead of 407.
            assert "padding" not in response, "Disabled credentials opened a new tunnel"
            while stream not in self.ended:
                self.receive()
        return stream

    def send(self, stream, data):
        if data:
            self.h2.send_data(stream, data)
            self.flush()

    def read(self, stream, size=None):
        while not self.data[stream] or (size is not None and len(self.data[stream]) < size):
            assert stream not in self.ended, f"Existing tunnel {stream} ended"
            self.receive()
        amount = size if size is not None else len(self.data[stream])
        result = bytes(self.data[stream][:amount])
        del self.data[stream][:amount]
        return result


def https_stream(proxy, stream, port):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = tls_context("http/1.1").wrap_bio(incoming, outgoing, server_hostname="127.0.0.1")

    def pump(operation):
        while True:
            try:
                result = operation()
            except ssl.SSLWantReadError:
                proxy.send(stream, outgoing.read())
                incoming.write(proxy.read(stream))
            else:
                proxy.send(stream, outgoing.read())
                return result

    pump(tls.do_handshake)

    def check():
        request = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode()
        pump(lambda: tls.write(request))
        response = b""
        while b"\r\n\r\n" not in response:
            response += pump(lambda: tls.read(4096))
        headers, body = response.split(b"\r\n\r\n", 1)
        assert headers.startswith(b"HTTP/1.1 200"), headers
        while len(body) < len(b"origin"):
            body += pump(lambda: tls.read(4096))
        assert body == b"origin", body

    return check


def caddy_config(auth, proxy, origin, relay, panel, route_ports=None):
    config = (ROOT / "deploy/exit/caddy/Caddyfile").read_text()
    connect = (ROOT / "deploy/exit/caddy/connect.caddy").read_text()
    config = config.replace("import connect.caddy", connect)
    config = config.replace("admin off", "admin off\n default_bind 127.0.0.1\n skip_install_trust\n auto_https disable_redirects")
    config = config.replace("email {$ACME_EMAIL}", "")
    config = config.replace(":443, {$NAIVE_DOMAIN}", f"https://:{proxy}, https://127.0.0.1:{proxy}")
    start = config.index("tls {")
    end = config.index("import naive_connect direct", start)
    config = config[:start] + "tls internal\n" + config[end:]
    config = config.replace("auth:8081", f"127.0.0.1:{auth}").replace("uot:1080", f"127.0.0.1:{relay}")
    config = config.replace("acl {", f"ports {origin}\n acl {{\n allow 127.0.0.1")
    start = config.index("root * /srv")
    config = config[:start] + f"""handle /subscriptions/* {{
    reverse_proxy 127.0.0.1:{panel} {{
        header_up Host 127.0.0.1:{panel}
    }}
}}
respond "blog"
}}
"""
    if route_ports:
        start = config.index(f"https://:{proxy},")
        global_options, site = config[:start], config[start:]
        config = global_options
        for route, port in route_ports.items():
            address = f"https://:{port}, https://127.0.0.1:{port}"
            block = site.replace(f"https://:{proxy}, https://127.0.0.1:{proxy}", address, 1)
            config += block.replace("import naive_connect direct", f"import naive_connect {route}", 1)
    config += f"""https://127.0.0.1:{origin} {{
    tls internal
    respond "origin"
}}
"""
    return config


def exercise_route_policy(directory, shell, panel, entries, origin, udp, processes):
    accounts = credentials(directory)
    target = f"127.0.0.1:{origin}"
    uot_target = "sp.v2.udp-over-tcp.arpa:0"
    def stack(*args):
        return subprocess.check_output([shell, "ctl", *args], cwd=directory, timeout=30).decode().strip()

    def call(method, path, body=None, cookie=None):
        headers = {"Content-Type": "application/json"} if body is not None else {}
        if cookie:
            headers["Cookie"] = cookie
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", panel, timeout=35)) as conn:
            conn.request(method, path, body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read(), response.getheader("Set-Cookie")

    def datagram(proxy, stream, message):
        proxy.send(stream, struct.pack("!H", len(message)) + message)
        size = struct.unpack("!H", proxy.read(stream, 2))[0]
        assert proxy.read(stream, size) == message

    def open_pair(proxy, account, message):
        check = https_stream(proxy, proxy.open(target, account), origin)
        stream = proxy.open(uot_target, account)
        proxy.send(stream, b"\x01\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp))
        check()
        datagram(proxy, stream, message)
        return check, stream

    def reject_pair(proxy):
        for destination in (target, uot_target):
            proxy.open(destination, accounts["temporary"], accepted=False)
            proxy.open(destination, accounts["temporary"], accepted=False, claimed_route="direct")

    (directory / "routes.conf").write_text("".join(
        f"{route} 127.0.0.1:{port}\n" for route, port in entries.items() if route != "direct"
    ))
    stack("user", "routes", "temporary", *entries)
    feed = urlsplit(stack("user", "subscription", "temporary")).path
    before = stack("user", "link", "temporary").splitlines()
    assert len(before) == len(entries)
    assert destinations(base64.b64decode(call("GET", feed)[1]).decode().splitlines()) == destinations(before)
    with contextlib.ExitStack() as resources:
        connections = {}
        for route, port in entries.items():
            proxy = Proxy(port)
            resources.callback(proxy.socket.close)
            connections[route] = proxy
        active = [
            (proxy, *open_pair(proxy, account, b"before route change"))
            for proxy in connections.values() for account in accounts.values()
        ]

        status, _, cookie = call("POST", "/session", "{}")
        assert status == 204
        cookie = cookie.split(";", 1)[0]
        selected = [route for route in entries if route != "chain"]
        status, error, _ = call("POST", "/users/temporary/routes", json.dumps({"ids": selected}), cookie)
        assert status == 204, error
        assert stack("user", "routes", "temporary").split(",") == selected
        status, details, _ = call("GET", "/details", cookie=cookie)
        assert status == 200 and next(user for user in json.loads(details)["users"]
                                      if user["name"] == "temporary")["routes"] == selected
        status, _, _ = call("POST", "/users/temporary/link/chain", "{}", cookie)
        assert status >= 400
        links = stack("user", "link", "temporary").splitlines()
        assert len(links) == len(before) - 1
        assert not (directory / "clients/temporary/share-link-route-chain.txt").exists()
        assert destinations(base64.b64decode(call("GET", feed)[1]).decode().splitlines()) == destinations(links)
        reject_pair(connections["chain"])
        stale = Proxy(entries["chain"])
        resources.callback(stale.socket.close)
        reject_pair(stale)
        for route, proxy in connections.items():
            open_pair(proxy, accounts["default"], b"other account")
            if route != "chain":
                open_pair(proxy, accounts["temporary"], b"other route")
        for proxy, check, stream in active:
            check()
            datagram(proxy, stream, b"existing tunnel after route change")
        stack("user", "routes", "temporary", "chain")
        assert not (directory / "clients/temporary/share-link.txt").exists()
        assert not (directory / "clients/temporary/naive.json").exists()
        for destination in (target, uot_target):
            connections["direct"].open(destination, accounts["temporary"], accepted=False,
                                       claimed_route="chain")
        assert len(base64.b64decode(call("GET", feed)[1]).decode().splitlines()) == 1
        stack("user", "routes", "temporary", "--all")
        assert stack("user", "link", "temporary").splitlines() == before
        open_pair(connections["chain"], accounts["temporary"], b"route restored")
        assert all(child.poll() is None for child, _ in processes)


def authenticated_chains(directory, binary, openssl, exits, start, resources):
    def openssl_run(*args, output=False):
        result = subprocess.run([openssl, *args], cwd=directory, capture_output=True)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        if output:
            return result.stdout

    def issue(name, usage):
        extensions = ["-addext", "extendedKeyUsage=" + usage]
        if usage == "serverAuth":
            extensions += ["-addext", "subjectAltName=DNS:exit.test"]
        openssl_run("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-subj", "/CN=" + name, "-keyout", name + ".key", "-out", name + ".csr", *extensions)
        openssl_run("x509", "-req", "-in", name + ".csr", "-CA", "route-ca.pem", "-CAkey", "route-ca.key",
                    "-set_serial", str(len(list(directory.glob("*.csr"))) + 1), "-days", "1",
                    "-copy_extensions", "copy", "-out", name + ".pem")

    def allocate():
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            return listener.getsockname()[1]

    def launch(mode, name, port, target, *options):
        start([binary, "-mode", mode, "-listen", f"127.0.0.1:{port}", "-target", f"127.0.0.1:{target}",
               "-ca", "route-ca.pem", "-cert", name + ".pem", "-key", name + ".key", *options], name + "-" + mode)
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.1):
                    return
            except OSError:
                time.sleep(.05)
        raise RuntimeError(f"{name} {mode} did not start")

    openssl_run("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-subj", "/CN=route proof CA", "-keyout", "route-ca.key", "-out", "route-ca.pem", "-days", "1",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    issue("exit", "serverAuth")
    for route in exits:
        issue(route, "clientAuth")
    port_map = {}
    exit_ports = {}
    for route, target in exits.items():
        der = openssl_run("pkey", "-in", route + ".key", "-pubout", "-outform", "DER", output=True)
        receive_port = allocate()
        launch("exit", "exit", receive_port, target, "-peer-key-sha256", hashlib.sha256(der).hexdigest(),
               "-max-connections", "32")
        exit_ports[route] = receive_port

        transit = Hop(receive_port)
        worker = threading.Thread(target=transit.serve_forever)
        worker.start()
        resources.callback(worker.join)
        resources.callback(transit.server_close)
        resources.callback(transit.shutdown)
        entry_port = allocate()
        launch("entry", route, entry_port, transit.server_address[1], "-server-name", "exit.test")
        port_map[route] = entry_port

    for cert in (None, "alternate-chain"):
        context = ssl.create_default_context(cafile=str(directory / "route-ca.pem"))
        if cert:
            context.load_cert_chain(directory / (cert + ".pem"), directory / (cert + ".key"))
        with socket.create_connection(("127.0.0.1", exit_ports["chain"]), timeout=5) as raw:
            try:
                with context.wrap_socket(raw, server_hostname="exit.test") as wrapped:
                    assert wrapped.recv(1) == b"", "Untrusted relay received a response"
            except ssl.SSLError:
                pass
    print("PASS: missing certificate and valid certificate for a different route were rejected", flush=True)
    return port_map


class Hop(socketserver.ThreadingTCPServer):
    daemon_threads = True
    def __init__(self, to):
        self.target = ("127.0.0.1", to)
        super().__init__(("127.0.0.1", 0), Bridge)


class Bridge(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection(self.server.target) as upstream:
            peers = {self.request: upstream, upstream: self.request}
            while True:
                ready, _, _ = select.select(list(peers), [], [])
                for peer in ready:
                    try:
                        data = peer.recv(65536)
                    except ConnectionResetError:
                        return
                    if not data:
                        return
                    peers[peer].sendall(data)


def credentials(directory):
    result = {}
    for row in (directory / ".state/users").read_text().splitlines():
        name, user, secret, *_ = row.split(":")
        result[name] = f"{user}:{secret}"
    return result


def exercise(directory, sh, direct, relay, parallel, chain, tail, origin, udp, auth, panel):
    def stack(*args):
        return subprocess.check_output([sh, str(directory / "ctl"), *args], cwd=directory, timeout=30)

    def call(method, path, body=None, cookie=None, operation=None):
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", panel, timeout=10)) as conn:
            headers = {"Content-Type": "application/json"}
            if cookie:
                headers["Cookie"] = cookie
            if operation:
                headers["X-Panel-Operation"] = operation
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            return response.status, response.read(), response.getheader("Set-Cookie")

    status, _, cookie = call("POST", "/session", "{}")
    assert status == 204, status
    cookie = cookie.split(";", 1)[0]

    assert call("GET", "/setup")[0] == 401
    status, config, _ = call("GET", "/setup", cookie=cookie)
    assert status == 200, (status, config)
    setup = json.loads(config)
    assert (setup["exit"], setup["relay"], setup["ingress"]) == (
        "notes.example.com", "192.0.2.10", "bundled",
    )
    assert setup["routes"] == [
        {"id": "relay", "hops": ["192.0.2.10:443"], "exitId": "local"},
        {"id": "parallel", "hops": [f"127.0.0.1:{parallel.server_address[1]}"], "exitId": "local"},
        {"id": "chain", "hops": [f"127.0.0.1:{chain.server_address[1]}", f"127.0.0.1:{tail.server_address[1]}"], "exitId": "local"},
    ]

    subscription = "/users/temporary/subscription/"
    assert call("POST", subscription + "copy", "{}")[0] == 401
    status, message, _ = call("POST", subscription + "copy", "{}", cookie)
    assert status == 200
    url = json.loads(message)["link"]
    assert stack("user", "subscription", "temporary").decode().strip() == url
    feed = urlsplit(url).path

    def check_feed(path, username="temporary"):
        connection = http.client.HTTPSConnection("127.0.0.1", direct, context=tls_context("http/1.1"), timeout=15)
        with contextlib.closing(connection):
            connection.request("GET", path)
            response = connection.getresponse()
            assert response.status == 200
            assert response.getheader("Cache-Control") == "no-store"
            message = response.read()
        assert destinations(base64.b64decode(message, validate=True).decode().splitlines()) == destinations(stack("user", "link", username).splitlines())

    check_feed(feed)
    all_links = stack("user", "link", "temporary").splitlines()
    for route_id, expected in zip(("direct", "relay", "parallel", "chain"), all_links, strict=True):
        status, message, _ = call("POST", "/users/temporary/link/" + route_id, "{}", cookie)
        assert status == 200 and json.loads(message)["link"].encode() == expected
    routes_file = directory / "routes.conf"
    saved_routes = routes_file.read_text()
    routes_file.unlink()
    env = directory / ".env"
    settings = env.read_text()
    env.write_text(settings.replace("RELAY_ADDRESS=192.0.2.10", "RELAY_ADDRESS="))
    try:
        check_feed(feed)
        status, config, _ = call("GET", "/setup", cookie=cookie)
        assert status == 200 and json.loads(config)["relay"] == ""
        assert len(base64.b64decode(call("GET", feed)[1]).splitlines()) == 1
    finally:
        env.write_text(settings)
        routes_file.write_text(saved_routes)
    check_feed(feed)
    def save_route(action, route_id, label, hops, session=cookie):
        payload = json.dumps({"action": action, "id": route_id, "label": label, "hops": hops})
        return call("POST", "/setup/routes", payload, session)[0]

    legacy = stack("user", "link", "temporary", "relay")
    assert save_route("edit", "relay", "Two-hop", ["192.0.2.10:443"]) == 204
    assert stack("user", "link", "temporary", "relay") == legacy
    assert stack("user", "subscription", "temporary").decode().strip() == url
    check_feed(feed)
    assert save_route("edit", "relay", "Two-hop", ["192.0.2.11:8443", "192.0.2.10:443"]) == 204
    updated = stack("user", "link", "temporary", "relay").decode().strip()
    assert urlsplit(updated).hostname == "192.0.2.11"
    assert urlsplit(updated).port == 8443
    assert urlsplit(updated).fragment != urlsplit(legacy.decode().strip()).fragment
    assert (directory / "clients/temporary/share-link-2hop.txt").read_text().strip() == updated
    assert save_route("edit", "direct", "Direct", ["192.0.2.11"]) == 409
    assert save_route("edit", "relay", "Two-hop", ["192.0.2.10:443"]) == 204

    assert save_route("rename", "direct", "Home exit", [], session=None) == 401
    assert save_route("rename", "direct", "Home exit", []) == 400
    assert save_route("rename", "chain", "Chained entry", []) == 400
    assert save_route("create", "preview", "Alternate entry", ["192.0.2.45:8443"]) == 204
    assert save_route("edit", "preview", "Alternate chained", ["192.0.2.46", f"127.0.0.1:{tail.server_address[1]}"]) == 204
    assert save_route("edit", "preview", "Broken", ["192.0.2.46", "192.0.2.46"]) == 409
    assert save_route("create", "preview", "Duplicate", ["192.0.2.47"]) == 409
    assert routes_file.read_text() == saved_routes
    assert (directory / ".state/routes.conf").is_file()
    status, config, _ = call("GET", "/setup", cookie=cookie)
    assert status == 200
    paths = json.loads(config)["codedRoutes"]
    assert "192.0.2.46" in paths["preview"]["caption"]
    assert "Alternate chained" not in paths["preview"]["caption"]
    assert stack("user", "subscription", "temporary").decode().strip() == url
    check_feed(feed)
    link = stack("user", "link", "temporary", "preview").decode().strip()
    assert urlsplit(link).hostname == "192.0.2.46" and "192.0.2.46" in unquote(urlsplit(link).fragment)

    stack("user", "rename", "temporary", "renamed")
    check_feed(feed, "renamed")
    stack("user", "rename", "renamed", "temporary")

    def change(path, body):
        operation = str(uuid.uuid4())
        status, message, _ = call("POST", path, body, cookie, operation)
        assert status == 202, (status, message)
        for _ in range(150):
            status, message, _ = call("GET", "/operations/" + operation, cookie=cookie)
            if status == 200 and json.loads(message).get("done"):
                result = json.loads(message)
                assert not result.get("error"), result
                return
            time.sleep(.05)
        raise AssertionError("panel operation did not complete")

    accounts = credentials(directory)
    target = f"127.0.0.1:{origin}"
    uot_target = "sp.v2.udp-over-tcp.arpa:0"
    connections = [Proxy(port) for port in (direct, relay, parallel.server_address[1], chain.server_address[1])]
    checks = []

    def datagram(proxy, stream, message):
        proxy.send(stream, struct.pack("!H", len(message)) + message)
        size = struct.unpack("!H", proxy.read(stream, 2))[0]
        assert proxy.read(stream, size) == message

    def blog():
        with contextlib.closing(http.client.HTTPSConnection("127.0.0.1", direct,
            context=tls_context("http/1.1"), timeout=5)) as web:
            web.request("GET", "/")
            response = web.getresponse()
            assert response.status == 200 and response.read() == b"blog"

    try:
        for proxy in connections:
            proxy.open(target, accounts["default"], accepted=False, spoof=True)
            for name in ("default", "temporary"):
                check = https_stream(proxy, proxy.open(target, accounts[name]), origin)
                stream = proxy.open(uot_target, accounts[name])
                proxy.send(stream, b"\x01\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp))
                check()
                datagram(proxy, stream, b"before")
                checks.append((proxy, check, stream))
        blog()

        change("/users/temporary/access/disable", "{}")
        assert b"temporary:disabled" in stack("user", "details")
        assert call("GET", feed)[0] == 404
        for proxy in connections:
            proxy.open(target, accounts["temporary"], accepted=False)
            proxy.open(uot_target, accounts["temporary"], accepted=False)
            proxy.open(target, accounts["default"])
        for proxy, check, stream in checks:
            check()
            datagram(proxy, stream, b"after disabling")
        blog()

        stack("user", "enable", "temporary")
        check_feed(feed)
        status, message, _ = call("GET", "/details", cookie=cookie)
        assert status == 200 and any(row["name"] == "temporary" and row["enabled"] for row in json.loads(message)["users"])
        for proxy in connections:
            proxy.open(target, accounts["temporary"])
            proxy.open(uot_target, accounts["temporary"])

        status, message, _ = call("POST", subscription + "rotate", "{}", cookie)
        assert status == 200
        replacement = urlsplit(json.loads(message)["link"]).path
        assert replacement != feed and call("GET", feed)[0] == 404
        check_feed(replacement)
        assert call("POST", subscription + "revoke", "{}", cookie)[0] == 204
        assert call("GET", replacement)[0] == 404
        feed = urlsplit(stack("user", "subscription", "temporary").decode().strip()).path
        check_feed(feed)
        stack("user", "remove", "temporary")
        assert call("GET", feed)[0] == 404
        for proxy in connections:
            proxy.open(target, accounts["temporary"], accepted=False)
        parallel.shutdown()
        parallel.server_close()
        alternate = Proxy(chain.server_address[1])
        try:
            alternate.open(target, accounts["default"])
        finally:
            alternate.socket.close()
        auth.terminate()
        auth.wait(timeout=10)
        for proxy in connections:
            proxy.open(target, accounts["default"], accepted=False)
            proxy.open(uot_target, accounts["default"], accepted=False)
        for proxy, check, stream in checks:
            check()
            datagram(proxy, stream, b"authorizer offline")
        blog()
    finally:
        for proxy in connections:
            proxy.socket.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("caddy", type=lambda path: Path(path).resolve())
    parser.add_argument("sing_box", type=lambda path: Path(path).resolve())
    parser.add_argument("--authorizer", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--panel", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--shell", default="sh")
    parser.add_argument("--route-policy-proof", action="store_true")
    parser.add_argument("--route-relay", type=lambda path: Path(path).resolve())
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    if args.route_relay and not args.route_policy_proof:
        parser.error("--route-relay requires --route-policy-proof")

    with tempfile.TemporaryDirectory() as temp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        directory = Path(temp)
        settings = "NAIVE_DOMAIN=notes.example.com\nACME_EMAIL=admin@example.com\nRELAY_ADDRESS=192.0.2.10\n"
        if args.route_policy_proof:
            settings += "ROUTE_ACCESS=on\n"
        (directory / ".env").write_text(settings)
        # ctl resolves its own directory, so the fixture needs a scratch checkout.
        shutil.copy(ROOT / "ctl", directory)
        prepare_ctl(ROOT, directory)
        for command in (("generate",), ("user", "add", "temporary")):
            subprocess.run([args.shell, str(directory / "ctl"), *command],
                           capture_output=True, check=True, timeout=30)

        sockets = [socket.socket() for _ in range(9 if args.route_policy_proof else 5)]
        for listener in sockets:
            listener.bind(("127.0.0.1", 0))
        ports = [listener.getsockname()[1] for listener in sockets]
        blog_port, origin_port, relay_port, auth_port, panel_port = ports[:5]
        route_ports = None
        if args.route_policy_proof:
            route_ids = ("direct", "relay", "parallel", "chain", "alternate-chain")
            route_ports = dict(zip(route_ids, [blog_port, *ports[5:]], strict=True))
        for listener in sockets:
            listener.close()
        udp.bind(("127.0.0.1", 0))
        udp_port = udp.getsockname()[1]
        udp.settimeout(.1)
        done = threading.Event()

        def echo():
            while not done.is_set():
                try:
                    message, address = udp.recvfrom(65536)
                except TimeoutError:
                    continue
                udp.sendto(message, address)

        worker = threading.Thread(target=echo)
        worker.start()
        relay = json.loads((ROOT / "deploy/exit/uot/config.json").read_text())
        relay["inbounds"][0].update(listen="127.0.0.1", listen_port=relay_port)
        (directory / "uot.json").write_text(json.dumps(relay))
        hop = Hop(route_ports["relay"] if route_ports else blog_port)
        parallel = Hop(route_ports["parallel"] if route_ports else blog_port)
        tail = Hop(route_ports["chain"] if route_ports else blog_port)
        chain = Hop(tail.server_address[1])
        relays = [hop, parallel, tail, chain]
        if route_ports:
            # The final relay host has separate forwarding listeners for the two chains.
            alternate_tail = Hop(route_ports["alternate-chain"])
            alternate_chain = Hop(alternate_tail.server_address[1])
            relays.extend((alternate_tail, alternate_chain))
        route_workers = [threading.Thread(target=proxy.serve_forever) for proxy in relays]
        for route_worker in route_workers:
            route_worker.start()
        (directory / "routes.conf").write_text(
            f"parallel 127.0.0.1:{parallel.server_address[1]}\n"
            f"chain 127.0.0.1:{chain.server_address[1]} 127.0.0.1:{tail.server_address[1]}\n"
        )
        (directory / "Caddyfile").write_text(caddy_config(auth_port, blog_port, origin_port, relay_port, panel_port, route_ports))
        authorizer = [args.authorizer, "-listen", f"127.0.0.1:{auth_port}"]
        env = {**os.environ, "XDG_DATA_HOME": str(directory / "data"),
               "XDG_CONFIG_HOME": str(directory / "config")}
        processes = []

        def start(command, name):
            log = directory / (name + ".log")
            with log.open("wb") as output:
                child = subprocess.Popen(command, cwd=directory, env=env,
                                         stdout=output, stderr=subprocess.STDOUT)
            processes.append((child, log))

        try:
            for command in (
                authorizer,
                [args.panel, "-shell", args.shell, "-port", str(panel_port)],
                [args.sing_box, "run", "-c", "uot.json"],
                [args.caddy, "run", "--config", "Caddyfile", "--adapter", "caddyfile"],
            ):
                start(command, Path(command[0]).stem)
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", blog_port), timeout=.1):
                        break
                except OSError:
                    if any(child.poll() is not None for child, _ in processes):
                        raise RuntimeError("Caddy or sing-box stopped during startup")
                    time.sleep(.1)
            else:
                raise RuntimeError("Caddy did not open the test listener")
            if route_ports:
                entries = {"direct": blog_port, "relay": hop.server_address[1],
                           "parallel": parallel.server_address[1], "chain": chain.server_address[1],
                           "alternate-chain": alternate_chain.server_address[1]}
                with contextlib.ExitStack() as resources:
                    if args.route_relay:
                        chains = {route: route_ports[route] for route in ("chain", "alternate-chain")}
                        entries.update(authenticated_chains(directory, args.route_relay, args.openssl,
                                                           chains, start, resources))
                    exercise_route_policy(directory, args.shell, panel_port, entries, origin_port, udp_port, processes)
            else:
                exercise(directory, args.shell, blog_port, hop.server_address[1], parallel, chain, tail, origin_port, udp_port, processes[0][0], panel_port)
            assert all(child.poll() is None for child, _ in processes[1:])
        except Exception:
            for _, log in processes:
                print(log.read_text(errors="replace")[-12000:])
            raise
        finally:
            for child, _ in processes:
                child.terminate()
            for child, _ in processes:
                child.wait(timeout=10)
            done.set()
            worker.join()
            for proxy in relays:
                proxy.shutdown()
                proxy.server_close()
            for route_worker in route_workers:
                route_worker.join()
    if args.route_policy_proof:
        print("PASS: stale profiles and forged route headers denied for new HTTPS/UoT streams; existing streams and other routes survived")
    else:
        print("PASS: direct, parallel and chained HTTPS/UoT, live panel disable, CLI enable/revoke, subscriptions, blog, and authorizer outage")


if __name__ == "__main__":
    main()
