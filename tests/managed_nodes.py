"""Exercise unified node registration and a private two-relay route through Setup.

Requires Linux root, iproute2, WireGuard, OpenSSL, curl, a built node and panel,
Caddy with the OREM forwardproxy module, authorizer and sing-box. All network
interfaces, listeners and credentials are temporary and isolated in namespaces.
"""

import argparse
import contextlib
import concurrent.futures
import base64
import hashlib
import urllib.parse
import json
import os
from pathlib import Path
import secrets
import shutil
import shlex
import signal
import subprocess
import sys
import tempfile
import time

from wireguard_transport import run, stop, interrupt

from ctl_fixture import prepare_ctl

ROOT = Path(__file__).resolve().parents[1]
HOSTS = {"controller": "198.18.55.1", "entry": "198.18.55.2", "middle": "198.18.55.3", "exit": "198.18.55.4"}
NAMES = "198.18.55.1 controller.test\n93.184.216.34 example.com\n198.18.55.4 exit.test\n127.0.0.1 localhost\n"


def destinations(links):
    return {link.split("#", 1)[0] for link in links}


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
    # Globally scoped address contained entirely inside the isolated fabric.
    # Xray rejects private/special destination ranges by default.
    run("ip", "-n", result["controller"], "addr", "add", "93.184.216.34/32", "dev", "lo")
    run("ip", "-n", result["exit"], "route", "add", "93.184.216.34/32", "via", HOSTS["controller"])
    run("ip", "-n", result["exit"], "addr", "add", "1.1.1.1/32", "dev", "lo")
    run("ip", "-n", result["exit"], "addr", "add", "8.8.8.8/32", "dev", "lo")
    return result


def certificates(directory):
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=OREM lab TLS",
        "-addext", "subjectAltName=DNS:controller.test,DNS:exit.test,DNS:example.com", "-keyout", str(directory / "tls.key"), "-out", str(directory / "tls.pem"))
    tls_dir = directory / "tls"
    tls_dir.mkdir(mode=0o700)
    shutil.copy(directory / "tls.pem", tls_dir / "cert.pem")
    shutil.copy(directory / "tls.key", tls_dir / "key.pem")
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
 handle /cover-test {{
  respond "existing site"
 }}
 reverse_proxy 127.0.0.1:8090
}}
https://example.com {{
 {tls}
 handle /cover-test {{
  respond "existing site"
 }}
 respond "origin"
}}
""".replace("servers { protocols h1 h2 }", "servers {\n protocols h1 h2\n }"))


DNS = r"""
import socket,struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((__import__('sys').argv[1],53))
while True:
 q,a=s.recvfrom(4096)
 if len(q)>=12:
  reply=q[:2]+b'\x81\x80'+q[4:6]+b'\x00\x01\x00\x00\x00\x00'+q[12:]+b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc6\x12\x37\x01'
  s.sendto(reply,a)
"""


def exercise(args):
    print(f"Starting isolated managed node test (master adoption: {args.master_adoption})", flush=True)
    with tempfile.TemporaryDirectory(prefix="orem-managed-") as temp, contextlib.ExitStack() as stack:
        directory = Path(temp)
        ns = network(stack, "orem-n-" + secrets.token_hex(4))
        certificates(directory)
        configs(directory)
        checkout = directory / "controller"
        checkout.mkdir()
        for name in ("ctl", "compose.yaml"):
            shutil.copy(ROOT / name, checkout / name)
        prepare_ctl(ROOT, checkout)
        (checkout / ".env").write_text("NAIVE_DOMAIN=controller.test\nACME_EMAIL=lab@example.test\nROUTE_ACCESS=on\n")
        run("sh", str(checkout / "ctl"), "generate")
        exit_id = "lab-exit-" + secrets.token_hex(4) if args.installer_image else "exit"
        install_dir = Path("/opt/orem/nodes") / exit_id
        state = install_dir / "state" if args.installer_image else directory / "exit-state"
        if not args.installer_image:
            state.mkdir(mode=0o700)
        else:
            unit = "orem-node-" + exit_id + ".service"
            unit_file = Path("/etc/systemd/system") / unit
            dropin = unit_file.with_suffix(".service.d")
            assert not any(path.exists() for path in (install_dir, unit_file, dropin))
            dropin.mkdir(mode=0o755)
            (dropin / "lab.conf").write_text(f"""[Service]
NetworkNamespacePath=/run/netns/{ns['exit']}
BindReadOnlyPaths=/etc/netns/{ns['exit']}/hosts:/etc/hosts
Environment=SSL_CERT_FILE={directory / 'tls.pem'}
ExecStart=
ExecStart={install_dir}/orem-node run -config {install_dir}/registration.json -interval 1s
""")
            def remove_installation():
                subprocess.run(["systemctl","disable","--now",unit],capture_output=True)
                unit_file.unlink(missing_ok=True)
                shutil.rmtree(dropin)
                subprocess.run(["systemctl","daemon-reload"],check=True)
                subprocess.run(["systemctl","reset-failed",unit],capture_output=True)
                if install_dir.exists(): shutil.rmtree(install_dir)
            stack.callback(remove_installation)
        for name, source in (("orem-caddy",args.caddy),("orem-auth",args.authorizer),("orem-uot",args.sing_box),("connect.caddy",ROOT/"deploy/exit/caddy/connect.caddy"),("egress.json",ROOT/"deploy/exit/managed/egress.json")):
            shutil.copy(source,directory/name)
        if args.xray and args.hysteria:
            shutil.copy(args.xray,directory/"orem-xray")
            shutil.copy(args.hysteria,directory/"orem-hysteria")
        env = {**os.environ, "SSL_CERT_FILE": str(directory / "tls.pem"), "OREM_PROBE_BIN": str(args.sing_box), "XDG_DATA_HOME": str(directory / "data"), "XDG_CONFIG_HOME": str(directory / "config")}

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
            result = subprocess.run(["ip", "netns", "exec", ns["controller"], "curl", "--silent", "--show-error", "--noproxy", "*", "--max-time", "300", *headers, *cookies, *data, "-w", "\n%{http_code}", "http://127.0.0.1:8090"+path], capture_output=True, text=True, timeout=305, check=True).stdout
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

        def start_controller(name, root, key):
            return start("controller", name, args.panel, "-stack", root, "-port", "8090", "-public-host", "controller.test", "-exit-policy-key", key, "-relay-enrollment-url", "https://controller.test/relay-enroll", "-relay-gateway", "controller.test:17442", "-relay-gateway-name", "controller.test", "-relay-image", args.installer_image or "orem-test:local", "-relay-probe-ca", directory/"tls.pem")

        def verify_cover(profiles):
            features = run("curl", "--version")
            for link in profiles:
                profile = urllib.parse.urlsplit(link)
                if profile.scheme not in ("vless", "trojan", "hysteria2"):
                    continue
                if profile.scheme == "hysteria2" and "HTTP3" not in features:
                    continue
                host = urllib.parse.parse_qs(profile.query)["sni"][0]
                resolve = [] if profile.hostname == host else ["--resolve", f"{host}:{profile.port}:{profile.hostname}"]
                versions = ["--http3-only"] if profile.scheme == "hysteria2" else ["--http1.1"]
                if profile.scheme != "hysteria2" and "HTTP2" in features:
                    versions.append("--http2")
                for version in versions:
                    base = ["ip", "netns", "exec", ns["controller"], "curl", "--silent", "--show-error", "--noproxy", "*", "--max-time", "10", "--cacert", str(directory/"tls.pem"), *resolve, version]
                    url = f"https://{host}:{profile.port}"
                    assert run(*base, "--fail", url+"/cover-test") == "existing site", (profile.scheme, version)
                    assert run(*base, "-o", "/dev/null", "-w", "%{http_code}", url+"/panel/") == "404", (profile.scheme, version)

        try:
            controller_process = start_controller("panel", checkout, directory/"policy.key")
            start("controller", "controller-caddy", args.caddy, "run", "--config", directory/"controller.Caddyfile", "--adapter", "caddyfile")
            start("exit", "dns", sys.executable, "-c", DNS, "1.1.1.1")
            start("exit", "resolver", sys.executable, "-c", DNS, "8.8.8.8")
            wait(lambda: api("/session", {})[0]==204, "controller did not start")
            wait(lambda: bool(run("ip","netns","exec",ns["entry"],"curl","--silent","--show-error","--fail","--noproxy","*","--max-time","2","--cacert",str(directory/"tls.pem"),"https://controller.test/session")),"controller TLS did not start")
            agents = {}
            for role in ("entry", "middle", "exit"):
                is_exit = role=="exit"
                payload = {"address":HOSTS[role],"linkPort":443 if is_exit else 29546,"firstPort":0 if is_exit else 29443,"lastPort":0 if is_exit else 29455,"gatewayPort":17442 if is_exit else 0,"stateDir":str(state) if is_exit and not args.installer_image else "","exitHost":"exit.test" if is_exit else "","tlsDir":str(directory/"tls") if is_exit else "","users":["default"] if is_exit else []}
                if is_exit:
                    payload["webUpstream"]="https://controller.test" if args.master_adoption else "https://example.com"
                status,body=api("/setup/nodes/"+(exit_id if is_exit else role),payload)
                assert status==201, (role,status,body)
                command=json.loads(body)["command"]
                if is_exit and args.installer_image:
                    install = ["ip","netns","exec",ns[role],"sh"]
                    for attempt in range(2):
                        result = subprocess.run(install,input=command,env=env,text=True,capture_output=True,timeout=210)
                        if result.returncode:
                            print(result.stdout,result.stderr,file=sys.stderr)
                            print(run("journalctl","-u",unit,"-n","80","--no-pager"),file=sys.stderr)
                            raise RuntimeError(f"exit installation attempt {attempt+1} failed")
                        if attempt==0:
                            signin=(state/"node-token").read_bytes()
                            signer=(state/"exit/pki/signer.pem").read_bytes()
                        else:
                            assert (state/"node-token").read_bytes()==signin
                            assert (state/"exit/pki/signer.pem").read_bytes()==signer
                    continue
                registration=json.loads(command.split("<<'OREM_REGISTRATION'\n",1)[1].split("\nOREM_REGISTRATION",1)[0])
                if not is_exit:
                    node_state=directory/(role+"-state"); node_state.mkdir(mode=0o700)
                    registration["stateDir"]=str(node_state)
                config=directory/(role+".json");config.write_text(json.dumps(registration));config.chmod(0o600)
                agents[role] = start(role,role+"-agent",args.node,"run","-config",config,"-interval","1s")
            wait(lambda: len(records())==3 and all(record.get("Applied",0)>0 and record.get("node",{}).get("publicKey") for record in records().values()), "nodes did not acknowledge registration")
            wait(lambda: all(record.get("streams") for record in records().values()), "nodes did not confirm the stream-capable release")
            status,body=api("/setup/routes",{"action":"exit","id":"archive","label":"Archive","exitId":exit_id,"host":"exit.test"})
            assert status==204,(status,body)
            assert (state/"exit/pki/gateway.pem").exists(), "exit identity was not provisioned"
            assert (state/"exit/Caddyfile").exists(), "exit engine was not provisioned"
            if args.all_protocols and not args.master_adoption:
                status,body=api("/setup/routes",{"action":"enable-protocols","id":"archive"})
                assert status==204,(status,body)
            route={"id":"pilot","label":"Private chain","exitId":exit_id,"hop":HOSTS["entry"]+":29443","transits":[{"node":"middle","hop":HOSTS["middle"]+":29443"}]}
            if args.all_protocols and not args.master_adoption:
                route["allProtocols"]=True
            status,body=api("/setup/relays/entry/listener/prepare",route)
            assert status==202,(status,body)
            def entry_ready():
                r=records()["entry"]
                return r.get("Applied",0)==r.get("Published",-1) and bool(r.get("PublishedListeners"))
            wait(entry_ready,"entry listener was not activated")
            status,body=api("/setup/relays/entry/listener/publish",route)
            assert status==204,(status,body)
            snapshots=records()
            if args.all_protocols and not args.master_adoption:
                for role,count in (("entry",1),("middle",2),("exit",1)):
                    peers_raw=run("ip","netns","exec",ns[role],"wg","show","orem0","latest-handshakes").splitlines()
                    assert len(peers_raw)==count and all(line.split()[-1]!="0" for line in peers_raw), (role,peers_raw)
            else:
                wait(lambda: all("orem0" not in run("ip","netns","exec",ns[role],"wg","show","interfaces").split() for role in ("entry","middle","exit")),"TCP-only route retained WireGuard")
            def applied_relay(role):
                return json.loads((checkout/".state/exit-policy"/(role+".policy")).read_text())["payload"]["relay"]["listeners"][0]
            entry_plan=applied_relay("entry")
            middle_plan=applied_relay("middle")
            assert entry_plan["streams"] and entry_plan["identity"]["gateway"]==HOSTS["middle"]+":29443"
            assert middle_plan["streams"] and not middle_plan.get("bind") and middle_plan["forwardTo"]==HOSTS["exit"]+":17442"
            assert middle_plan["peer"]==HOSTS["entry"]
            profile = run("sh",str(checkout/"ctl"),"user","link","default","pilot")
            assert HOSTS["entry"]+":29443" in profile
            subscription = run("sh",str(checkout/"ctl"),"user","subscription","default")
            if args.master_adoption:
                print("Checking native master migration and existing subscriptions", flush=True)
                # The existing relay listeners and enrollment identities are
                # already resident on the staged native agent. Recreate the
                # old logical catalog before transferring master ownership.
                (checkout/".env").write_text((checkout/".env").read_text().replace("NAIVE_DOMAIN=controller.test","NAIVE_DOMAIN=exit.test"))
                config=checkout/".state/routes.conf"
                lines=[]
                for line in config.read_text().splitlines():
                    if line.startswith("# exit-route archive ") or line.startswith("# label archive "): continue
                    if line.startswith("# relay-exit pilot "):
                        line="pilot "+route["hop"]+" "+route["transits"][0]["hop"]
                    lines.append(line)
                config.write_text("\n".join(lines)+"\n")
                direct_before=run("sh",str(checkout/"ctl"),"user","link","default","direct").splitlines()
                pilot_before=run("sh",str(checkout/"ctl"),"user","link","default","pilot").splitlines()
                subscription=run("sh",str(checkout/"ctl"),"user","subscription","default")
                def verify_master_link(link, denied=False):
                    test_env={**env,"OREM_TEST_PROFILE":link,"OREM_TEST_DENIED":"1" if denied else "0"}
                    result=subprocess.run(["ip","netns","exec",ns["controller"],str(args.probe_test),"-test.run","^TestPublishedProfileTraffic$","-test.v"],env=test_env,text=True,capture_output=True,timeout=35)
                    assert result.returncode==0,(link.split(":",1)[0],denied,result.stdout,result.stderr)
                time.sleep(3)
                for link in direct_before+pilot_before: verify_master_link(link)
                status,body=api("/setup/routes",{"action":"adopt-master","exitId":exit_id})
                assert status==204,(status,body)
                direct=run("sh",str(checkout/"ctl"),"user","link","default","direct").splitlines()
                assert len(direct)==4 and direct[0]==direct_before[0]
                assert run("sh",str(checkout/"ctl"),"user","link","default","pilot").splitlines()==pilot_before
                assert run("sh",str(checkout/"ctl"),"user","subscription","default")==subscription
                feed=run("ip","netns","exec",ns["controller"],"curl","--fail","--silent","--cacert",str(directory/"tls.pem"),subscription)
                assert destinations(direct+pilot_before)<=destinations(base64.b64decode(feed).decode().splitlines())
                time.sleep(3)
                for link in direct+pilot_before: verify_master_link(link)
                verify_cover(direct)
                run("sh",str(checkout/"ctl"),"user","routes","default","pilot")
                time.sleep(3)
                for link in direct: verify_master_link(link,True)
                for link in pilot_before: verify_master_link(link)
                assert run("sh",str(checkout/"ctl"),"user","subscription","default")==subscription
                print("PASS: staged master adoption preserved Direct and relay identity, published four profiles, verified subscription and single-route revocation")
                return
            failed_route = {**route, "id":"pilot-fail", "label":"Second route", "hop":HOSTS["entry"]+":29446", "transits":[{"node":"middle","hop":HOSTS["middle"]+":29446"}]}
            status, body = api("/setup/relays/entry/listener/prepare",failed_route)
            assert status == 202, (status,body)
            def second_ready():
                record=records()["entry"]
                return record.get("Applied",0)==record.get("Published",-1) and "29446" in record.get("PublishedListeners",{})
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
            parallel_profile=run("sh",str(checkout/"ctl"),"user","link","default","pilot")
            assert destinations(parallel_profile.splitlines())==destinations(profile.splitlines())
            profile=parallel_profile
            assert HOSTS["entry"]+":29446" in run("sh",str(checkout/"ctl"),"user","link","default","pilot-fail")
            if args.all_protocols and args.probe_test:
                def links(name, route_id):
                    return run("sh",str(checkout/"ctl"),"user","link",name,route_id).splitlines()
                def probe(link, denied=False):
                    test_env={**env,"OREM_TEST_PROFILE":link,"OREM_TEST_DENIED":"1" if denied else "0"}
                    result=subprocess.run(["ip","netns","exec",ns["controller"],str(args.probe_test),"-test.run","^TestPublishedProfileTraffic$","-test.v"],env=test_env,text=True,capture_output=True,timeout=35)
                    assert result.returncode==0,(link.split(":",1)[0],denied,result.stdout,result.stderr)
                def verify(profiles, denied=False):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                        list(pool.map(lambda link:probe(link,denied),profiles))
                assert {link.split(":",1)[0] for link in profile.splitlines()} == {"naive+https","vless","trojan","hysteria2"}
                feed=run("ip","netns","exec",ns["controller"],"curl","--fail","--silent","--cacert",str(directory/"tls.pem"),subscription)
                assert destinations(profile.splitlines()) <= destinations(base64.b64decode(feed).decode().splitlines())
                run("sh",str(checkout/"ctl"),"user","add","control")
                run("sh",str(checkout/"ctl"),"user","routes","control","pilot","pilot-fail")
                wait(lambda: records()[exit_id].get("Applied",0)==records()[exit_id].get("Published",-1),"control account policy not ready")
                time.sleep(3)
                control=links("control","pilot")
                verify(control)
                verify(profile.splitlines())
                direct_profiles=links("default","archive")
                assert len(direct_profiles)==4
                verify(direct_profiles)
                # The namespace rule blocks only the inter-node WireGuard port.
                rule=["iptables","-I","INPUT","-i","eth0","-p","udp","--dport","443","-j","DROP"]
                run("ip","netns","exec",ns["exit"],*rule)
                try:
                    tcp_profiles=[link for link in profile.splitlines() if not link.startswith("hysteria2:")]
                    verify(tcp_profiles)
                    hy=next(link for link in profile.splitlines() if link.startswith("hysteria2:"))
                    result=subprocess.run(["ip","netns","exec",ns["controller"],str(args.probe_test),"-test.run","^TestPublishedProfileTraffic$","-test.v"],env={**env,"OREM_TEST_PROFILE":hy},capture_output=True,timeout=35)
                    assert result.returncode!=0,"Hysteria bypassed the failed WireGuard link"
                    verify(tcp_profiles)
                    assert run("sh",str(checkout/"ctl"),"user","subscription","default")==subscription
                finally:
                    rule[1]="-D"
                    run("ip","netns","exec",ns["exit"],*rule)
                verify(profile.splitlines())
                print("PASS: WireGuard UDP outage preserved TCP profiles and UoT; Hysteria recovered")
                verify_cover(profile.splitlines())
                verify_cover(direct_profiles)
                # Global switches keep the reservations but change actual sockets,
                # the subscription and the health-check selection on every node.
                paths_file = checkout/".state/exit-policy/protocol-paths.json"
                reserved = json.loads(paths_file.read_text())

                def switch_protocols(disabled):
                    status, body = api("/setup/protocols", {"disabled": disabled})
                    assert status == 204, (status, body)

                    def applied():
                        code, data = api("/setup")
                        setup = json.loads(data)
                        return code == 200 and set(setup["disabledProtocols"]) == set(disabled) and not setup.get("protocolPending")

                    wait(applied, "global protocol policy not acknowledged")
                    assert json.loads(paths_file.read_text()) == reserved, "switch changed reserved ports"
                    listening = {}
                    for role in ("entry", "middle", "exit"):
                        for transport, flags in (("tcp", "-ltn"), ("udp", "-lun")):
                            sockets = run("ip", "netns", "exec", ns[role], "ss", "-H", flags)
                            listening[role, transport] = {line.split()[3].rsplit(":", 1)[-1] for line in sockets.splitlines()}
                    for path in reserved.values():
                        for role, forwards in path["forwards"].items():
                            for protocol, forward in zip(("vless", "trojan", "hysteria2"), forwards, strict=True):
                                port = forward["bind"].rsplit(":", 1)[-1]
                                transport = "udp" if forward.get("udp") else "tcp"
                                expected = protocol not in disabled and (transport == "udp" or role == "entry")
                                assert (port in listening[role, transport]) == expected, (role, protocol, port)
                        engine = path["engine"]
                        for protocol, field, transport in (("vless", "realityPort", "tcp"), ("trojan", "trojanPort", "tcp"), ("hysteria2", "hysteriaPort", "udp")):
                            assert (str(engine[field]) in listening["exit", transport]) == (protocol not in disabled), ("exit", protocol)
                    current_links = links("default", "pilot")
                    assert {link.split(":", 1)[0] for link in current_links} == {"naive+https", "vless", "trojan", "hysteria2"} - set(disabled)
                    feed = run("ip", "netns", "exec", ns["controller"], "curl", "--fail", "--silent", "--cacert", str(directory/"tls.pem"), subscription)
                    assert all(line.split(":", 1)[0] not in disabled for line in base64.b64decode(feed).decode().splitlines())

                switch_protocols(["trojan"])
                verify(links("default", "pilot"))
                switch_protocols(["vless", "trojan", "hysteria2"])
                verify(links("default", "pilot"))
                status, result = api("/setup/routes/pilot/latency", {})
                assert status == 200 and set(json.loads(result)["protocols"]) == {"naive"}, result
                switch_protocols([])
                assert links("default", "pilot") == profile.splitlines()
                assert links("default", "archive") == direct_profiles
                verify(direct_profiles)
                print("PASS: global protocol switches closed relay and exit sockets and preserved subscriptions and reservations")
                # Keep the same authenticated streams open while the external
                # issuer replaces its leaf and key. Fresh handshakes must see
                # the new key without replacing any engine process.
                echo_port=24443
                echo_code="""
import socketserver, ssl, sys
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
with socketserver.ThreadingTCPServer(('93.184.216.34', 24443), Echo) as server:
    server.socket=context.wrap_socket(server.socket,server_side=True)
    server.serve_forever()
"""
                start("controller","tls-echo",sys.executable,"-c",echo_code,directory/"tls.pem",directory/"tls.key")
                wait(lambda: ":24443" in run("ip","netns","exec",ns["controller"],"ss","-lnt"),"TLS echo server did not start")
                streams=[]
                done=directory/"rotation-done"
                for index, link in enumerate(profile.splitlines()):
                    ready=directory/f"rotation-ready-{index}"
                    continuity_env={**env,"OREM_TEST_PROFILE":link,"OREM_TEST_CONTINUITY_TARGET":f"93.184.216.34:{echo_port}","OREM_TEST_CONTINUITY_SERVER_NAME":"example.com","OREM_TEST_CONTINUITY_READY":str(ready),"OREM_TEST_CONTINUITY_DONE":str(done)}
                    log=stack.enter_context((directory/f"rotation-{index}.log").open("w+"))
                    process=subprocess.Popen(["ip","netns","exec",ns["controller"],str(args.probe_test),"-test.run","^TestPublishedProfileContinuity$","-test.v"],env=continuity_env,stdout=log,stderr=log)
                    stack.callback(stop,process)
                    streams.append((process,ready,log))
                wait(lambda: all(ready.exists() and p.poll() is None for p,ready,_ in streams),"persistent streams did not start",30)
                renewed_key=directory/"renewed.key"
                renewed_cert=directory/"renewed.pem"
                csr=directory/"renewed.csr"
                extension=directory/"renewed.ext"
                extension.write_text("subjectAltName=DNS:exit.test\nextendedKeyUsage=serverAuth\n")
                run("openssl","req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=exit.test","-keyout",str(renewed_key),"-out",str(csr))
                run("openssl","x509","-req","-in",str(csr),"-CA",str(directory/"tls.pem"),"-CAkey",str(directory/"tls.key"),"-CAcreateserial","-days","2","-extfile",str(extension),"-out",str(renewed_cert))
                public=subprocess.check_output(["openssl","x509","-in",renewed_cert,"-pubkey","-noout"])
                der=subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=public)
                pin=base64.b64encode(hashlib.sha256(der).digest()).decode()
                for src,dest in ((renewed_cert,directory/"tls/cert.pem"),(renewed_key,directory/"tls/key.pem")):
                    next_file=dest.with_suffix(".next")
                    shutil.copy(src,next_file)
                    os.replace(next_file,dest)
                def check_new_key():
                    if any(p.poll() is not None for p,_,_ in streams):
                        raise RuntimeError("a persistent stream ended during TLS renewal")
                    for link in direct_profiles:
                        if not link.startswith(("trojan:","hysteria2:")): continue
                        pinned={**env,"OREM_TEST_PROFILE":link,"OREM_TEST_CONTINUITY_TARGET":f"93.184.216.34:{echo_port}","OREM_TEST_CONTINUITY_SERVER_NAME":"example.com","OREM_TEST_PUBLIC_KEY_PIN":pin}
                        try:
                            result=subprocess.run(["ip","netns","exec",ns["controller"],str(args.probe_test),"-test.run","^TestPublishedProfileContinuity$","-test.v"],env=pinned,capture_output=True,timeout=20)
                        except subprocess.TimeoutExpired:
                            return False
                        if result.returncode!=0: return False
                    return True
                wait(check_new_key,"Trojan and Hysteria did not load the renewed key",100)
                expected=subprocess.check_output(["openssl","x509","-in",renewed_cert,"-serial","-noout"]).strip()
                handshake=subprocess.run(["ip","netns","exec",ns["controller"],"openssl","s_client","-connect",HOSTS["exit"]+":443","-servername","exit.test","-showcerts"],input=b"",capture_output=True,timeout=10,check=True)
                served=subprocess.check_output(["openssl","x509","-serial","-noout"],input=handshake.stdout).strip()
                assert served==expected,"Caddy still serves the old certificate"
                done.touch()
                for process,_,log in streams:
                    assert process.wait(timeout=10)==0,log.name
                verify(direct_profiles)
                print("PASS: all four existing streams survived certificate rotation; fresh TLS handshakes use the renewed certificate")
                neighbor=links("default","pilot-fail")
                run("sh",str(checkout/"ctl"),"user","routes","default","pilot-fail","archive")
                time.sleep(4)
                verify(profile.splitlines(),True)
                # A regular TLS handshake on REALITY must not reach the direct Naive gateway.
                naive=urllib.parse.urlsplit(next(link for link in profile.splitlines() if link.startswith("naive+https:")))
                reality=urllib.parse.urlsplit(next(link for link in profile.splitlines() if link.startswith("vless:")))
                bypass=naive._replace(netloc=naive.netloc.rsplit(":",1)[0]+":"+str(reality.port)).geturl()
                verify([bypass],True)
                verify(control)
                verify(neighbor)
                verify(direct_profiles)
                assert run("sh",str(checkout/"ctl"),"user","subscription","default")==subscription
                feed=run("ip","netns","exec",ns["controller"],"curl","--fail","--silent","--cacert",str(directory/"tls.pem"),subscription)
                assert not destinations(profile.splitlines()) & destinations(base64.b64decode(feed).decode().splitlines())
                run("sh",str(checkout/"ctl"),"user","routes","default","--all")
                time.sleep(3)
                print("PASS: four public profiles HTTPS/UDP, one-route revocation of all old profiles, control user and neighbor remain healthy, stable subscription URL")
                # Separate credentials establish that each engine contributes
                # independently to the controller's durable user counter.
                traffic_users = {}
                for protocol in ("naive+https", "vless", "trojan", "hysteria2"):
                    name = "traffic-" + protocol.split("+")[0]
                    run("sh", str(checkout/"ctl"), "user", "add", name)
                    run("sh", str(checkout/"ctl"), "user", "routes", name, "archive")
                    traffic_users[name] = next(link for link in links(name,"archive") if link.startswith(protocol+":"))
                time.sleep(4)
                verify(list(traffic_users.values()))
                def traffic_totals():
                    status, body = api("/details")
                    if status != 200: return {}
                    return {row["name"]:row.get("trafficBytes",0) for row in json.loads(body)["users"] if row["name"] in traffic_users}
                try:
                    wait(lambda: len(traffic_totals()) == 4 and all(value > 0 for value in traffic_totals().values()), "one or more protocol traffic counters did not report", 50)
                except RuntimeError:
                    print("Controller traffic totals:",traffic_totals(),file=sys.stderr)
                    login_names={row.split(":")[1]:row.split(":")[0] for row in (checkout/".state/users").read_text().splitlines() if row.split(":")[0] in traffic_users}
                    ledger_path=state/"traffic.json"
                    if ledger_path.exists():
                        ledger=json.loads(ledger_path.read_text())
                        print("Exit traffic totals:",{login_names[k]:v for k,v in ledger["bytes"].items() if k in login_names},file=sys.stderr)
                        for source,counts in ledger["sources"].items():
                            print("Exit traffic source:",source.split(":")[0],{login_names[k]:v for k,v in counts.items() if k in login_names},file=sys.stderr)
                    for path in (state/"exit/traffic").glob("*.json"):
                        counters=json.loads(path.read_text())["bytes"]
                        print("Caddy counters:",{login_names[k]:v for k,v in counters.items() if k in login_names},file=sys.stderr)
                    if args.installer_image:
                        journal=run("journalctl","-u",unit,"-n","120","--no-pager")
                        print("\n".join(line for line in journal.splitlines() if "traffic" in line.lower()),file=sys.stderr)
                    raise
                time.sleep(8)
                before_traffic = traffic_totals()
                time.sleep(4)
                assert traffic_totals() == before_traffic, "repeated reports duplicated user traffic"
                print("PASS: all four protocol traffic counters reached the controller without duplication")
            def healthy(route_id):
                status,body=api("/setup/routes/"+route_id+"/latency",{})
                if status != 200: return False
                result = json.loads(body)
                return "milliseconds" in result and not result.get("status")
            wait(lambda: healthy("archive") and healthy("pilot"),"direct and relay HTTPS not ready")
            if args.installer_image:
                run("systemctl","restart",unit)
            else:
                stop(agents["exit"])
                agents["exit"]=start("exit","exit-restored",args.node,"run","-config",directory/"exit.json","-interval","1s")
            wait(lambda: healthy("archive") and healthy("pilot") and healthy("pilot-fail"),"exit restart did not restore routes",60)
            assert run("sh",str(checkout/"ctl"),"user","subscription","default")==subscription
            if args.all_protocols and args.probe_test:
                deadline=time.monotonic()+45
                while True:
                    try:
                        verify(profile.splitlines())
                        verify(control)
                        verify(direct_profiles)
                        break
                    except AssertionError:
                        if time.monotonic()>deadline: raise
                        time.sleep(.5)
                assert all(traffic_totals().get(name,0) >= total for name,total in before_traffic.items()), "exit restart lost account traffic"
                print("PASS: all four profiles and durable traffic totals remain usable after the exit restart")
                # Break only the exit's controller connection. All public and
                # private traffic remains usable while local engine processes recover.
                firewall = ["ip", "netns", "exec", ns["exit"], "iptables"]
                rule = ["OUTPUT", "-p", "tcp", "-d", HOSTS["controller"], "--dport", "443", "-j", "REJECT"]
                run(*firewall, "-A", *rule)
                try:
                    def engine_pids():
                        pids = {"orem-xray": set(), "orem-hysteria": set()}
                        for pid in run("ip", "netns", "pids", ns["exit"]).split():
                            try:
                                binary = Path(os.readlink(f"/proc/{pid}/exe")).name
                            except FileNotFoundError:
                                continue
                            if binary in pids:
                                pids[binary].add(int(pid))
                        return pids
                    for failed, surviving in (("orem-xray", "orem-hysteria"), ("orem-hysteria", "orem-xray")):
                        before = engine_pids()
                        assert before[failed] and before[surviving]
                        for pid in before[failed]:
                            os.kill(pid, signal.SIGKILL)
                        deadline = time.monotonic() + 55
                        while True:
                            try:
                                verify(control)
                                verify(direct_profiles)
                                break
                            except AssertionError:
                                if time.monotonic() > deadline:
                                    raise
                                time.sleep(.5)
                        after = engine_pids()
                        assert after[surviving] == before[surviving], "a healthy protocol engine was restarted"
                        assert len(after[failed]) == len(before[failed]) and after[failed].isdisjoint(before[failed]), "failed engine was not repaired"
                    print("PASS: each failed engine recovered without restarting the healthy protocol while the controller was unreachable")
                finally:
                    run(*firewall, "-D", *rule)
                # Reconfigure the same logical route with a separate physical generation.
                status,body=api("/setup")
                assert status==200
                revision=json.loads(body)["revision"]
                replacement={"id":"path-pilot-next","replace":"pilot","revision":revision,"label":"Private chain","exitId":exit_id,"hop":HOSTS["middle"]+":29449","transits":[{"node":"entry","hop":HOSTS["entry"]+":29449"}],"allProtocols":True}
                before=links("default","pilot")
                status,body=api("/setup/relays/middle/listener/prepare",replacement)
                assert status==202,(status,body)
                assert links("default","pilot")==before
                verify(before)
                status,body=api("/setup/relays/middle/listener/publish",replacement)
                assert status==204,(status,body)
                after=links("default","pilot")
                assert len(after)==4 and after!=before
                def secrets_by_protocol(profiles):
                    return {urllib.parse.urlsplit(link).scheme:(urllib.parse.urlsplit(link).username,urllib.parse.urlsplit(link).password) for link in profiles}
                assert secrets_by_protocol(before)==secrets_by_protocol(after),"replacement rotated stable route credentials"
                assert run("sh",str(checkout/"ctl"),"user","subscription","default")==subscription
                time.sleep(3)
                verify(after)
                verify(before,True)
                verify(links("control","pilot"))
                verify(neighbor)
                verify(direct_profiles)
                run("sh",str(checkout/"ctl"),"user","routes","default","pilot-fail","archive")
                time.sleep(3)
                verify(after,True)
                verify(links("control","pilot"))
                verify(neighbor)
                verify(direct_profiles)
                assert run("sh",str(checkout/"ctl"),"user","subscription","default")==subscription
                retirement_file=checkout/".state/exit-policy/retirements.json"
                wait(lambda: retirement_file.exists() and not json.loads(retirement_file.read_text()), "retired relay identity was not released")
                print("PASS: Setup replaced a two-relay path, preserved route credentials, ID, grants and subscription; old listeners and enrollment retired and revocation still works")
                run("sh",str(checkout/"ctl"),"user","routes","control","pilot-fail")
                status,body=api("/setup/routes",{"action":"remove","id":"pilot"})
                assert status==204,(status,body)
                wait(lambda: not json.loads(retirement_file.read_text()),"removed generation identity was not retired")
                assert "path-pilot-next" not in json.loads((checkout/".state/exit-policy/protocol-paths.json").read_text())
                verify(neighbor)
                verify(direct_profiles)
                print("PASS: deleting the reconfigured route released its physical generation")
            if args.installer_image:
                print("Checking release activation and enrollment preservation", flush=True)
                previous = (install_dir/"orem-node").resolve(strict=True)
                release = directory/"upgrade"
                release.mkdir()
                installer = release/"node"
                shutil.copy(previous, installer)
                with installer.open("ab") as binary:
                    binary.write(b"\nOREM fixture upgrade revision\n")
                for name in ("orem-caddy", "orem-auth", "orem-uot", "orem-xray", "orem-hysteria", "connect.caddy", "egress.json"):
                    shutil.copy(previous.parent/name, release/name)
                result = subprocess.run(["ip", "netns", "exec", ns["exit"], str(installer), "install"], input=(install_dir/"registration.json").read_bytes(), env=env, capture_output=True, timeout=220)
                assert result.returncode == 0, (result.stdout, result.stderr)
                assert (install_dir/"orem-node").resolve(strict=True) != previous, "changed release did not activate"
                assert not (install_dir/"release-pending.json").exists()
                assert (state/"node-token").read_bytes()==signin
                assert (state/"exit/pki/signer.pem").read_bytes()==signer
                if args.all_protocols and args.probe_test:
                    verify(neighbor)
                    verify(direct_profiles)
                print("PASS: exact Setup install command, repeat invocation and changed release activation preserved enrollment and working routes")
                # Exercise the actual upgrade command with the already built
                # tested image. Only registry pull/inspect is redirected; Docker
                # still extracts the real image assets and runs the installer.
                version = run("docker", "run", "--rm", args.installer_image, "version")
                if len(version) == 40 and all(c in "0123456789abcdef" for c in version):
                    shim_dir = directory/"upgrade-docker"
                    shim_dir.mkdir()
                    docker = shlex.quote(shutil.which("docker"))
                    image = shlex.quote(args.installer_image)
                    ref = shlex.quote("ghcr.io/keshon/orem-node:" + version)
                    shim = shim_dir/"docker"
                    shim.write_text(f"""#!/bin/sh
if [ "$1" = pull ] && [ "$2" = {ref} ]; then exit 0; fi
if [ "$1" = image ] && [ "$2" = inspect ] && [ "$5" = {ref} ]; then
    exec {docker} image inspect --format "$4" {image}
fi
exec {docker} "$@"
""")
                    shim.chmod(0o700)
                    upgrade_env = {**env, "PATH": str(shim_dir) + os.pathsep + env["PATH"]}
                    result = subprocess.run(["ip", "netns", "exec", ns["exit"], str(install_dir/"orem-node"), "upgrade", version, "-node", exit_id], env=upgrade_env, capture_output=True, timeout=300)
                    assert result.returncode == 0, (result.stdout, result.stderr)
                    assert (install_dir/"orem-node").resolve(strict=True) == previous
                    assert (state/"node-token").read_bytes() == signin
                    assert (state/"exit/pki/signer.pem").read_bytes() == signer
                    print("PASS: local upgrade command reused enrolled state and activated the tested image")
                # Force a real activation failure, after staging a complete but
                # unusable exit release. The installer must restart the previous
                # release and retain the enrolled identity and subscription.
                print("Checking automatic rollback with a 30-second installation deadline", flush=True)
                activated = (install_dir/"orem-node").resolve(strict=True)
                original_registration = (install_dir/"registration.json").read_bytes()
                shutil.copy("/bin/false", release/"orem-auth")
                result = subprocess.run(["ip", "netns", "exec", ns["exit"], str(installer), "install", "-timeout", "30s"], input=original_registration, env=env, capture_output=True, timeout=300)
                assert result.returncode != 0, "unusable release unexpectedly activated"
                assert (install_dir/"orem-node").resolve(strict=True) == activated, (result.stdout, result.stderr)
                assert not (install_dir/"release-pending.json").exists(), (result.stdout, result.stderr)
                assert (install_dir/"registration.json").read_bytes() == original_registration
                assert (state/"node-token").read_bytes() == signin
                assert (state/"exit/pki/signer.pem").read_bytes() == signer
                assert run("sh",str(checkout/"ctl"),"user","subscription","default") == subscription
                if args.all_protocols and args.probe_test:
                    verify(neighbor)
                    verify(direct_profiles)
                print("PASS: failed activation automatically restored the previous release, identity and routes")
            if args.all_protocols and args.probe_test:
                # Restore an older controller without resetting any traffic node.
                # Its explicitly authorized recovery must advance signed versions
                # past the revisions observed after the backup was taken.
                policy_key = checkout/"data/node-policy/signing.key"
                policy_key.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(directory/"policy.key", policy_key)
                backed_up_version = records()[exit_id]["Applied"]
                stop(controller_process)
                backup = directory/"controller.orem"
                ctl_binary = os.environ["OREM_CTL_BIN"]
                backup_passphrase = b"isolated controller backup fixture\n"
                subprocess.run([ctl_binary, "host", str(checkout), "backup", str(backup)], input=backup_passphrase, check=True, timeout=30)
                controller_process = start_controller("panel-before-recovery", checkout, policy_key)
                wait(lambda: api("/session", {})[0]==204, "controller did not return after backup")
                run("sh", str(checkout/"ctl"), "user", "disable", "default")
                wait(lambda: records()[exit_id]["Applied"] > backed_up_version and records()[exit_id]["Applied"] == records()[exit_id]["Published"], "post-backup policy did not apply")
                advanced = records()[exit_id]["Applied"]
                verify(direct_profiles, True)
                stop(controller_process)
                restored = directory/"restored-controller"
                subprocess.run([ctl_binary, "host", str(checkout), "restore", str(backup), str(restored)], input=backup_passphrase, check=True, timeout=30)
                checkout = restored
                controller_process = start_controller("panel-restored-backup", checkout, checkout/"data/node-policy/signing.key")
                wait(lambda: api("/session", {})[0]==204, "restored controller did not start")
                wait(lambda: records()[exit_id]["Applied"] > advanced and records()[exit_id]["Applied"] == records()[exit_id]["Published"], "restored controller could not advance the policy version", 60)
                assert run("sh", str(checkout/"ctl"), "user", "subscription", "default") == subscription
                # The acknowledged registry is live. Wait for old revoked
                # QUIC sessions to finish closing, then verify fresh clients.
                deadline = time.monotonic() + 45
                while True:
                    try:
                        verify(direct_profiles)
                        verify(neighbor)
                        break
                    except AssertionError:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(.5)
                print("PASS: encrypted controller restore advanced node policy versions and preserved subscription identity and all protocols")
            print("PASS: Setup registered three nodes, reconciled adjacent WireGuard links and published two-relay NaiveProxy routes after HTTPS and UoT checks; missing middle blocked publication; restart recovered both routes and subscription URL")
        except BaseException:
            for log in directory.glob("*.log"):
                print(f"{log.name}: {log.read_text()[-2500:]}",file=sys.stderr)
            raise


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("node","panel","caddy","authorizer","sing-box"):
        parser.add_argument("--"+name,type=lambda path:Path(path).resolve(strict=True),required=True)
    parser.add_argument("--installer-image",help="test actual Setup installation using an image with exit assets and host systemd")
    parser.add_argument("--all-protocols", action="store_true")
    parser.add_argument("--master-adoption", action="store_true")
    parser.add_argument("--probe-test",type=Path)
    parser.add_argument("--xray", type=Path)
    parser.add_argument("--hysteria", type=Path)
    args=parser.parse_args()
    if os.geteuid()!=0: parser.error("network namespace lab requires root")
    signal.signal(signal.SIGTERM,interrupt)
    signal.signal(signal.SIGHUP,interrupt)
    exercise(args)
