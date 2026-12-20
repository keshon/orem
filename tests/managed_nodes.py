"""Exercise unified node registration and a private two-relay route through Setup.

Requires Linux root, iproute2, WireGuard, OpenSSL, curl, a built node and panel,
Caddy with the OREM forwardproxy module, authorizer and sing-box. All network
interfaces, listeners and credentials are temporary and isolated in namespaces.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from wireguard_transport import run, stop, interrupt

ROOT = Path(__file__).resolve().parents[1]
HOSTS = {"controller": "198.18.55.1", "entry": "198.18.55.2", "middle": "198.18.55.3", "exit": "198.18.55.4"}
NAMES = "198.18.55.1 controller.test\n198.18.55.4 exit.test example.com\n127.0.0.1 localhost\n"


def namespace(stack, name):
    run("ip", "netns", "add", name)
    stack.callback(run, "ip", "netns", "delete", name)
    run("ip", "-n", name, "link", "set", "lo", "up")
    config = Path("/etc/netns") / name
    config.mkdir(parents=True, exist_ok=False)
    stack.callback(config.rmdir)
    hosts = config / "hosts"
    hosts.write_text(NAMES)
    stack.callback(hosts.unlink)


def network(stack, prefix):
    fabric = prefix + "-fabric"
    namespace(stack, fabric)
    run("ip", "-n", fabric, "link", "add", "bridge0", "type", "bridge")
    run("ip", "-n", fabric, "link", "set", "bridge0", "up")
    result = {}
    for i, (role, address) in enumerate(HOSTS.items()):
        name = prefix + "-" + role
        namespace(stack, name)
        result[role] = name
        peer = f"v{i}"
        run("ip", "-n", name, "link", "add", "eth0", "type", "veth", "peer", "name", peer, "netns", fabric)
        run("ip", "-n", name, "addr", "add", address + "/24", "dev", "eth0")
        run("ip", "-n", name, "link", "set", "eth0", "up")
        run("ip", "-n", fabric, "link", "set", peer, "master", "bridge0")
        run("ip", "-n", fabric, "link", "set", peer, "up")
    run("ip", "-n", result["exit"], "addr", "add", "1.1.1.1/32", "dev", "lo")
    return result


def certificates(directory):
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=OREM lab TLS",
        "-addext", "subjectAltName=DNS:controller.test,DNS:exit.test,DNS:example.com", "-keyout", str(directory / "tls.key"), "-out", str(directory / "tls.pem"))
    run("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "90", "-subj", "/CN=OREM lab relay CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-keyout", str(directory / "ca.key"), "-out", str(directory / "ca.pem"))
    run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-subj", "/CN=exit.test", "-addext", "subjectAltName=DNS:exit.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", str(directory / "gateway.key"), "-out", str(directory / "gateway.csr"))
    run("openssl", "x509", "-req", "-in", str(directory / "gateway.csr"), "-CA", str(directory / "ca.pem"), "-CAkey", str(directory / "ca.key"), "-set_serial", "1", "-days", "30", "-copy_extensions", "copy", "-out", str(directory / "gateway.pem"))
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(directory / "policy.pem"))
    seed = subprocess.check_output(["openssl", "pkey", "-in", directory / "policy.pem", "-outform", "DER"])[-32:]
    public = subprocess.check_output(["openssl", "pkey", "-in", directory / "policy.pem", "-pubout", "-outform", "DER"])[-32:]
    (directory / "policy.key").write_text((seed + public).hex())


def configs(directory):
    tls = f"tls {directory}/tls.pem {directory}/tls.key"
    (directory / "controller.Caddyfile").write_text(f"""{{
 admin off
 auto_https disable_redirects
 servers {{ protocols h1 h2 }}
}}
https://controller.test {{
 {tls}
 reverse_proxy 127.0.0.1:8090
}}
""".replace("servers { protocols h1 h2 }", "servers {\n protocols h1 h2\n }"))
    connect = (ROOT / "deploy/exit/caddy/connect.caddy").read_text().replace("auth:8081", "127.0.0.1:8081").replace("uot:1080", "127.0.0.1:1080")
    config = (ROOT / "deploy/exit/managed/relay.Caddyfile").read_text().replace("import connect.caddy", connect).replace("tls /tls/cert.pem /tls/key.pem", tls).replace("https://:8443", "https://exit.test").replace("enrollment-issuer:8082", "127.0.0.1:8082").replace("auth:8081", "127.0.0.1:8081")
    config += f"\nhttps://example.com {{\n {tls}\n respond \"origin\"\n}}\n"
    (directory / "exit.Caddyfile").write_text(config)
    (directory / "uot.json").write_text(json.dumps({"log":{"level":"warn"},"inbounds":[{"type":"http","tag":"uot","listen":"127.0.0.1","listen_port":1080}],"outbounds":[{"type":"direct","tag":"direct"}]}))


DNS = r"""
import socket,struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('1.1.1.1',53))
while True:
 q,a=s.recvfrom(4096)
 if len(q)>=12:
  reply=q[:2]+b'\x81\x80'+q[4:6]+b'\x00\x01\x00\x00\x00\x00'+q[12:]+b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc6\x12\x37\x04'
  s.sendto(reply,a)
"""


def exercise(args):
    with tempfile.TemporaryDirectory(prefix="orem-managed-") as temp, contextlib.ExitStack() as stack:
        directory = Path(temp)
        ns = network(stack, "orem-n-" + secrets.token_hex(4))
        certificates(directory)
        configs(directory)
        checkout = directory / "controller"
        checkout.mkdir()
        for name in ("ctl", "compose.yaml"):
            shutil.copy(ROOT / name, checkout / name)
        shutil.copytree(ROOT / "lib", checkout / "lib")
        (checkout / ".env").write_text("NAIVE_DOMAIN=controller.test\nACME_EMAIL=lab@example.test\nROUTE_ACCESS=on\n")
        run("sh", str(checkout / "ctl"), "generate")
        state = directory / "exit-state"
        state.mkdir(mode=0o700)
        peers = directory / "exit-peers"
        peers.mkdir(mode=0o700)
        env = {**os.environ, "SSL_CERT_FILE": str(directory / "tls.pem"), "XDG_DATA_HOME": str(directory / "data"), "XDG_CONFIG_HOME": str(directory / "config")}

        def start(role, name, *command):
            output = stack.enter_context((directory / (name + ".log")).open("w"))
            process = subprocess.Popen(["ip", "netns", "exec", ns[role], *map(str, command)], env=env, cwd=directory, stdout=output, stderr=output)
            stack.callback(stop, process)
            return process

        def api(path, body=None, cookie=True):
            headers = ["-H", "Content-Type: application/json"] if body is not None else []
            data = ["--data", json.dumps(body)] if body is not None else []
            jar = directory / "cookie"
            cookies = (["--cookie-jar", str(jar)] + (["--cookie", str(jar)] if jar.exists() else [])) if cookie else []
            result = subprocess.run(["ip", "netns", "exec", ns["controller"], "curl", "--silent", "--show-error", "--noproxy", "*", "--max-time", "150", *headers, *cookies, *data, "-w", "\n%{http_code}", "http://127.0.0.1:8090"+path], capture_output=True, text=True, timeout=155, check=True).stdout
            response, status = result.rsplit("\n", 1)
            return int(status), response

        def wait(predicate, description, timeout=40):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    if predicate(): return
                except (OSError, subprocess.CalledProcessError, ValueError): pass
                time.sleep(.25)
            raise RuntimeError(description)

        def records():
            return {file.stem:json.loads(file.read_text()) for file in (checkout/".state/exit-policy").glob("*.registration")}

        try:
            start("controller", "panel", args.panel, "-stack", checkout, "-port", "8090", "-public-host", "controller.test", "-exit-policy-key", directory/"policy.key", "-relay-enrollment-url", "https://controller.test/relay-enroll", "-relay-gateway", "controller.test:17442", "-relay-gateway-name", "controller.test", "-relay-image", "orem-test:local", "-relay-probe-ca", directory/"tls.pem")
            start("controller", "controller-caddy", args.caddy, "run", "--config", directory/"controller.Caddyfile", "--adapter", "caddyfile")
            start("exit", "exit-caddy", args.caddy, "run", "--config", directory/"exit.Caddyfile", "--adapter", "caddyfile")
            start("exit", "authorizer", args.authorizer, "-registry", state/"users", "-enrollment-state", peers, "-exit-policy-state", state)
            start("exit", "issuer", args.node, "-mode", "issuer", "-listen", "127.0.0.1:8082", "-state", peers, "-cert", directory/"ca.pem", "-key", directory/"ca.key", "-exit-policy-state", state)
            start("exit", "gateway", args.node, "-mode", "gateway", "-listen", ":17442", "-target", "127.0.0.1:9444", "-state", peers, "-cert", directory/"gateway.pem", "-key", directory/"gateway.key", "-ca", directory/"ca.pem")
            start("exit", "uot", args.sing_box, "run", "-c", directory/"uot.json")
            start("exit", "dns", sys.executable, "-c", DNS)
            wait(lambda: api("/session", {})[0]==204, "controller did not start")
            wait(lambda: bool(run("ip","netns","exec",ns["entry"],"curl","--silent","--show-error","--fail","--noproxy","*","--max-time","2","--cacert",str(directory/"tls.pem"),"https://controller.test/session")),"controller TLS did not start")
            agents = {}
            for role in ("entry", "middle", "exit"):
                is_exit = role=="exit"
                payload = {"address":HOSTS[role],"linkPort":29546,"firstPort":0 if is_exit else 29443,"lastPort":0 if is_exit else 29445,"gatewayPort":17442 if is_exit else 0,"stateDir":str(state) if is_exit else "","users":["default"] if is_exit else []}
                status,body=api("/setup/nodes/"+role,payload)
                assert status==201, (role,status,body)
                command=json.loads(body)["command"]
                registration=json.loads(command.split("<<'OREM_REGISTRATION'\n",1)[1].split("\nOREM_REGISTRATION",1)[0])
                if not is_exit:
                    node_state=directory/(role+"-state"); node_state.mkdir(mode=0o700)
                    registration["stateDir"]=str(node_state)
                config=directory/(role+".json");config.write_text(json.dumps(registration));config.chmod(0o600)
                agents[role] = start(role,role+"-agent",args.node,"run","-config",config,"-interval","1s")
            wait(lambda: len(records())==3 and all(record.get("Applied",0)>0 and record.get("node",{}).get("publicKey") for record in records().values()), "nodes did not acknowledge registration")
            status,body=api("/setup/routes",{"action":"exit","id":"archive","label":"Archive","exitId":"exit","host":"exit.test"})
            assert status==204,(status,body)
            route={"id":"pilot","label":"Private chain","exitId":"exit","hop":HOSTS["entry"]+":29443","transits":[{"node":"middle","hop":HOSTS["middle"]+":29443"}]}
            status,body=api("/setup/relays/entry/listener/prepare",route)
            assert status==202,(status,body)
            def entry_ready():
                r=records()["entry"]
                return r.get("Applied",0)==r.get("Published",-1) and bool(r.get("PublishedListeners"))
            wait(entry_ready,"entry listener was not activated")
            status,body=api("/setup/relays/entry/listener/publish",route)
            assert status==204,(status,body)
            snapshots=records()
            for role,count in (("entry",1),("middle",2),("exit",1)):
                peers_raw=run("ip","netns","exec",ns[role],"wg","show","orem0","latest-handshakes").splitlines()
                assert len(peers_raw)==count and all(line.split()[-1]!="0" for line in peers_raw), (role,peers_raw)
            middle_private=snapshots["middle"]["node"]["privateAddress"]
            exit_private=snapshots["exit"]["node"]["privateAddress"]
            entry_plan=snapshots["entry"]["Relay"]["listeners"][0]
            middle_plan=snapshots["middle"]["Relay"]["listeners"][0]
            assert entry_plan["identity"]["gateway"]==middle_private+":29443"
            assert middle_plan["bind"]==middle_private and middle_plan["forwardTo"]==exit_private+":17442"
            profile = run("sh",str(checkout/"ctl"),"user","link","default","pilot")
            assert HOSTS["entry"]+":29443" in profile
            subscription = run("sh",str(checkout/"ctl"),"user","subscription","default")
            failed_route = {**route, "id":"pilot-fail", "label":"Second route", "hop":HOSTS["entry"]+":29444", "transits":[{"node":"middle","hop":HOSTS["middle"]+":29444"}]}
            status, body = api("/setup/relays/entry/listener/prepare",failed_route)
            assert status == 202, (status,body)
            def second_ready():
                record=records()["entry"]
                return record.get("Applied",0)==record.get("Published",-1) and "29444" in record.get("PublishedListeners",{})
            wait(second_ready,"second route was not prepared")
            stop(agents["middle"])
            status,body=api("/setup/relays/entry/listener/publish",failed_route)
            assert status==409,(status,body)
            denied=subprocess.run(["sh",str(checkout/"ctl"),"user","link","default","pilot-fail"],capture_output=True)
            assert denied.returncode!=0,"unverified route is in the subscription"
            agents["middle"]=start("middle","middle-restored",args.node,"run","-config",directory/"middle.json","-interval","1s")
            wait(lambda: records()["middle"].get("Applied",0)==records()["middle"].get("Published",-1),"middle did not restore policy")
            deadline=time.monotonic()+15
            while True:
                status,body=api("/setup/relays/entry/listener/publish",failed_route)
                if status==204: break
                if time.monotonic()>deadline: raise RuntimeError(f"restored route failed: {status} {body}")
                time.sleep(.5)
            assert run("sh",str(checkout/"ctl"),"user","subscription","default")==subscription
            assert run("sh",str(checkout/"ctl"),"user","link","default","pilot")==profile
            assert HOSTS["entry"]+":29444" in run("sh",str(checkout/"ctl"),"user","link","default","pilot-fail")
            print("PASS: Setup registered three nodes, reconciled adjacent WireGuard links and published two-relay NaiveProxy routes after HTTPS and UoT checks; missing middle blocked publication; restart recovered both routes and subscription URL")
        except BaseException:
            for log in directory.glob("*.log"):
                print(f"{log.name}: {log.read_text()[-2500:]}",file=sys.stderr)
            raise


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("node","panel","caddy","authorizer","sing-box"):
        parser.add_argument("--"+name,type=lambda path:Path(path).resolve(strict=True),required=True)
    args=parser.parse_args()
    if os.geteuid()!=0: parser.error("network namespace lab requires root")
    signal.signal(signal.SIGTERM,interrupt)
    signal.signal(signal.SIGHUP,interrupt)
    exercise(args)
