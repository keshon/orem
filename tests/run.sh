#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/project" "$work/bin"
if [ -z "${OREM_CTL_BIN:-}" ]; then
    go -C "$ROOT/apps" build -o "$work/oremctl" ./cmd/oremctl
    OREM_CTL_BIN="$work/oremctl"
    export OREM_CTL_BIN
fi
cp "$ROOT/ctl" "$ROOT/compose.yaml" "$work/project/"
cd "$work/project"
export NAIVE_DOMAIN=notes.example.com ACME_EMAIL=test@example.com
export DOCKER_CALLS="$work/docker-calls"
export PATH="$work/bin:$PATH"
cat > "$work/bin/docker" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_CALLS"
case "$*" in
    'network inspect '*) [ "${MISSING_NETWORK:-false}" != true ] ;;
    *'caddy validate '*) [ "${FAIL_VALIDATION:-false}" != true ] ;;
esac
SH
chmod +x "$work/bin/docker"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
reject() {
    if sh ctl "$@" > "$work/rejected" 2>&1; then fail "Unexpected success: $*"; fi
}

sh ctl > "$work/help"
grep -Fq 'Usage: sh ctl COMMAND' "$work/help" || fail 'Bare ctl did not show help'
sh ctl help > "$work/explicit-help"
cmp "$work/help" "$work/explicit-help" || fail 'Bare ctl differs from help'
[ ! -e .env ] && [ ! -e .state ] && [ ! -e "$DOCKER_CALLS" ] || fail 'Help changed deployment state'

sh ctl generate > "$work/output"
[ -s .state/users ] && [ -s clients/naive.json ] || fail 'Missing generated files'
cp .state/users "$work/credentials"
cp .env "$work/env"
password=$(cut -d: -f3 .state/users)
if grep -Fq "$password" "$work/output"; then fail 'Password printed during generation'; fi
grep -Fq '"listen": "socks://127.0.0.1:1080"' clients/naive.json || fail 'Client listener is not loopback'
grep -Fq '@notes.example.com' clients/share-link.txt || fail 'Share link hostname missing'
sh ctl generate >/dev/null
cmp .state/users "$work/credentials" || fail 'Repeat generation rotated credentials'
[ ! -e .state/lock ] || fail 'Lock was not released'
[ ! -e "$DOCKER_CALLS" ] || fail 'Generate invoked Docker'

printf '\nUNRECOGNIZED=value\n' >> .env
reject generate
cp "$work/env" .env
printf 'NAIVE_DOMAIN=$(touch injected)\n' > .env
reject generate
[ ! -e injected ] || fail 'Shell expression executed'
cp "$work/env" .env
printf 'NAIVE_DOMAIN=bad..example.com\n' > .env
reject generate
cp "$work/env" .env
printf '\nHTTPS_ENTRYPOINT=http\n' >> .env
reject generate
cp "$work/env" .env

mkdir .state/lock
reject generate
rmdir .state/lock
printf 'malformed\n' > .state/users
reject client
cp "$work/credentials" .state/users
sh ctl client >/dev/null

sh ctl validate > "$work/output"
grep -Fq -- '--profile bundled build naive auth' "$DOCKER_CALLS" || fail 'Bundled build profile missing'
grep -Fq 'caddy validate --config /etc/caddy/Caddyfile' "$DOCKER_CALLS" || fail 'Caddy validation missing'
if grep -Fq 'up -d' "$DOCKER_CALLS"; then fail 'Validation started services'; fi

sh ctl up >/dev/null
grep -Fq 'up -d --wait --wait-timeout 180' "$DOCKER_CALLS" || fail 'Startup does not wait'
[ "$(cat .state/deployed-mode)" = bundled ] || fail 'Missing deployed-mode marker'
printf '\nTRAEFIK_MODE=external\n' >> .env
reject up
sh ctl down >/dev/null
[ ! -e .state/deployed-mode ] || fail 'Down retained deployed-mode marker'
cmp .state/users "$work/credentials" || fail 'Down changed credentials'
if grep -Eq 'down .*--volumes|down .*-v' "$DOCKER_CALLS"; then fail 'Down deletes volumes'; fi

: > "$DOCKER_CALLS"
export MISSING_NETWORK=true
reject up
if grep -Fq 'network create' "$DOCKER_CALLS"; then fail 'External mode created a network'; fi
export MISSING_NETWORK=false
: > "$DOCKER_CALLS"
sh ctl up >/dev/null
if grep -Fq -- '--profile bundled' "$DOCKER_CALLS"; then fail 'External startup enabled bundled Traefik'; fi
cmp .state/users "$work/credentials" || fail 'External deployment changed credentials'
if grep -Fq "$password" "$DOCKER_CALLS"; then fail 'Password exposed in Docker arguments'; fi

# Migrate the old two-line credential file without changing existing links.
legacy_login=$(cut -d: -f2 .state/users)
printf '%s\n%s\n' "$legacy_login" "$password" > .state/credentials
rm .state/users
sh ctl client >/dev/null
cut -d: -f1-3 "$work/credentials" > "$work/legacy-registry"
cmp .state/users "$work/legacy-registry" || fail 'Migration changed credentials'
[ ! -e .state/credentials ] || fail 'Migration left the obsolete credential store'
grep -Fq "$legacy_login:$password@" clients/naive.json || fail 'Migration broke the legacy client path'

sh ctl user add mom > "$work/output"
[ -s clients/mom/naive.json ] && [ -s clients/mom/share-link.txt ] || fail 'Missing per-user exports'
mom_password=$(awk -F: '$1 == "mom" {print $3}' .state/users)
[ "$mom_password" != "$password" ] || fail 'Users share a password'
if grep -Fq "$mom_password" "$work/output"; then fail 'Add printed a password'; fi
sh ctl users > "$work/list"
sh ctl user list > "$work/list2"
cmp "$work/list" "$work/list2" || fail 'List aliases differ'
grep -qx mom "$work/list" || fail 'User list missing mom'
if grep -Fq "$mom_password" "$work/list"; then fail 'List contains credentials'; fi
sh ctl user link mom > "$work/link"
cmp "$work/link" clients/mom/share-link.txt || fail 'Link command differs from export'
reject user add mom
reject user remove missing
reject user add ../escape
reject user add 'bad:name'
reject user add "$(printf 'new\ninjected')"
reject user add
cp .state/users "$work/two-users"

# An earlier deployment needs one explicit upgrade before access can change.
rm .state/live-auth
reject user add dad
cmp .state/users "$work/two-users" || fail 'Migration check changed users'
sh ctl up >/dev/null

: > "$DOCKER_CALLS"
sh ctl user add dad >/dev/null
sh ctl user disable dad >/dev/null
sh ctl user enable dad >/dev/null
sh ctl user remove dad >/dev/null
[ ! -s "$DOCKER_CALLS" ] || fail 'Live user changes called Docker'
cmp .state/users "$work/two-users" || fail 'Removal changed remaining users'
[ ! -e clients/dad/share-link.txt ] || fail 'Removal left a client link'

# Publication failure and interrupted export recovery are exercised directly
# against the Go transaction in internal/controller; retain the CLI failure case.
rm clients/mom/naive.json
mkdir clients/mom/naive.json
reject user add disrupted
grep -Fq 'Could not restore client files' "$work/rejected" || fail 'Recovery failure was masked'
cmp .state/users "$work/two-users" || fail 'Failed export changed registry'
rmdir clients/mom/naive.json
sh ctl client >/dev/null

sh ctl user remove default >/dev/null
[ ! -e clients/naive.json ] && [ ! -e clients/share-link.txt ] || fail 'Removing default left legacy exports'
reject user remove mom
sh ctl users > "$work/list"
grep -qx mom "$work/list" || fail 'Last-user guard lost mom'
sh ctl generate >/dev/null
[ "$(wc -l < .state/users | tr -d ' ')" = 1 ] || fail 'Generation recreated default'
# Account metadata and mutations use the same registry and preserve credentials.
sh ctl user add spare >/dev/null
sh ctl user link spare > "$work/spare-link"
sh ctl user rename spare renamed >/dev/null
[ ! -e clients/spare/share-link.txt ] || fail 'Rename left the old export'
sed 's/#NaiveProxy-spare$/#NaiveProxy-renamed/' "$work/spare-link" > "$work/renamed-link"
cmp "$work/renamed-link" clients/renamed/share-link.txt || fail 'Rename changed credentials'
sh ctl user disable renamed >/dev/null
[ ! -e clients/renamed/share-link.txt ] || fail 'Disable left an export'
reject user link renamed
sh ctl user details > "$work/details"
grep -Eq '^renamed:disabled:[0-9]{4}-[0-9]{2}-[0-9]{2}$' "$work/details" || fail 'Missing account status or creation date'
reject user disable mom
sh ctl user enable renamed >/dev/null
cmp "$work/renamed-link" clients/renamed/share-link.txt || fail 'Enable changed credentials'

# Explicit Compose arguments must retain this checkout's private override.
printf 'services: {}\n' > compose.override.yaml
: > "$DOCKER_CALLS"
COMPOSE_FILE=unrelated.yaml sh ctl status >/dev/null
grep -Fq -- "-f $(pwd)/compose.yaml -f $(pwd)/compose.override.yaml" "$DOCKER_CALLS" ||
    fail 'ctl ignored the local Compose override'

: > "$DOCKER_CALLS"
STACK_PANEL=on STACK_ENROLLMENT=on sh ctl status >/dev/null
grep -Fq -- "-f $(pwd)/compose.yaml -f $(pwd)/deploy/exit/enrollment.compose.yaml --profile enrollment -f $(pwd)/compose.override.yaml" "$DOCKER_CALLS" ||
    fail 'Enrollment must apply before the local Compose override'

sh ctl user link mom direct > "$work/direct-before"
printf '%s\n' 'entry-b 192.0.2.20' 'chain 192.0.2.30 192.0.2.20' > routes.conf
sh ctl client >/dev/null
sh ctl user link mom > "$work/all-routes"
[ "$(wc -l < "$work/all-routes" | tr -d ' ')" = 3 ] || fail 'Named routes missing from exports'
sh ctl user link mom direct > "$work/direct-after"
cmp "$work/direct-before" "$work/direct-after" || fail 'Named routes changed the direct profile'
sh ctl user link mom chain > "$work/chain"
grep -Fq '@192.0.2.30:443?sni=notes.example.com' "$work/chain" || fail 'Chained link did not select its entry'
cmp "$work/chain" clients/mom/share-link-route-chain.txt || fail 'Named file and selected link differ'
reject user link mom unknown
for bad in 'loop 192.0.2.20 192.0.2.20' 'direct 192.0.2.22' 'invalid 192.0.2.22:99999'; do
    printf '%s\n' "$bad" > routes.conf
    reject topology
done
printf '%s\n' 'a 192.0.2.20' 'b 192.0.2.20:443' > routes.conf
reject topology
printf '%s\n' 'a 192.0.2.20' 'b 192.0.2.30 192.0.2.20 192.0.2.40' > routes.conf
reject topology
rm routes.conf
sh ctl client >/dev/null
test ! -e clients/mom/share-link-route-chain.txt || fail 'Removed route left a generated export'

login=$(awk -F: '$1=="mom" {print $2}' .state/users)
sh ctl route exit remote-direct 'Remote direct' remote exit.example.com "$login"
sh ctl route create-to remote-relay 'Remote relay' remote 192.0.2.40
sh ctl user link mom remote-relay > "$work/remote-link"
grep -Fq '@192.0.2.40:443?sni=exit.example.com' "$work/remote-link" || fail 'Remote relay uses the wrong exit hostname'
cmp "$work/remote-link" clients/mom/share-link-route-remote-relay.txt || fail 'Remote relay exports differ'
reject user link renamed remote-relay
relay_subscription=$(sh ctl user subscription mom)
printf '%s\n' '# relay-transports remote-relay 29443 29444 29445' >> .state/routes.conf
[ "$(sh ctl user subscription mom)" = "$relay_subscription" ] || fail 'Upgrade changed the subscription URL'
printf '%s\n' "${relay_subscription##*/}" | sh ctl subscription-feed > "$work/relay-feed"
sed 's/#.*//' "$work/relay-feed" | grep -Fxq "$(sed 's/#.*//' "$work/remote-link")" || fail 'Upgrade lost the NaiveProxy relay profile'
if grep -Evq '^naive\+https://' "$work/relay-feed"; then fail 'Subscription exported a retired profile'; fi
reject route create-to missing 'Missing exit' other 192.0.2.41
reject route create local-chain 'Conflicting upstreams' 192.0.2.41 192.0.2.40
sh ctl route edit remote-relay 'Remote relay' 192.0.2.42
sh ctl user link mom remote-relay > "$work/remote-link"
grep -Fq '@192.0.2.42:443?sni=exit.example.com' "$work/remote-link" || fail 'Edit lost the managed exit assignment'
sh ctl topology | grep -Eq '^@relay-exit[[:space:]]+remote-relay[[:space:]]+remote[[:space:]]+exit.example.com$' ||
    fail 'Topology omitted remote relay assignment'

sh ctl route create tail Tail 192.0.2.50
sh ctl route create chain Chain 192.0.2.51 192.0.2.50
sh ctl user subscription renamed > "$work/subscription-before"
revision=$(sh ctl topology | sha256sum | cut -d' ' -f1)
reject route commit-reconnect 192.0.2.50:443 remote stale 0
sh ctl route plan-reconnect 192.0.2.50:443 remote "$revision" 24443 > "$work/prepared-routes"
grep -Fq '192.0.2.51:443 192.0.2.50:24443' "$work/prepared-routes" || fail 'Plan lost the transit port'
! grep -Fq '192.0.2.50:24443' .state/routes.conf || fail 'Planning changed the active config'
sh ctl route commit-reconnect 192.0.2.50:443 remote "$revision" 24443
grep -Fq '192.0.2.51:443 192.0.2.50:24443' .state/routes.conf || fail 'Apply lost the reviewed transit port'
sh ctl user subscription renamed > "$work/subscription-after"
cmp "$work/subscription-before" "$work/subscription-after" || fail 'Reconnect changed the subscription URL'
sh ctl user link renamed tail | grep -Fq '@192.0.2.50:443?sni=exit.example.com' || fail 'Reconnect lost an existing user'
sh ctl user link renamed chain | grep -Fq '@192.0.2.51:443?sni=exit.example.com' || fail 'Shared relay lost an upstream route'
reject user link renamed remote-direct
reject route commit-reconnect 192.0.2.50:443 remote "$revision" 24443

reject route remove direct
reject route remove relay
reject route remove remote-direct
sh ctl route remove remote-relay
reject user link mom remote-relay
test ! -e clients/mom/share-link-route-remote-relay.txt || fail 'Removed relay still has a client export'
sh ctl user subscription renamed > "$work/subscription-after-remove"
cmp "$work/subscription-before" "$work/subscription-after-remove" || fail 'Removing a relay changed a subscription URL'
sh ctl user link renamed chain | grep -Fq '@192.0.2.51:443?sni=exit.example.com' || fail 'Removing a relay changed another path'

# Assigning IDs changes display output and exports, never the route or token.
sh ctl route node-label relay:192.0.2.51:443 Entry B2B
sh ctl route node-label relay:192.0.2.50:443 Transit HC
sh ctl route node-label exit:remote Archive ARC
sh ctl topology | grep -Eq '^@coded-route[[:space:]]+chain.*B2B-HC-ARC$' ||
    fail 'Generated name did not reuse the short ID across relay ports'
sh ctl user link renamed chain | grep -Fq '@192.0.2.51:443?sni=exit.example.com#B2B-HC-ARC' ||
    fail 'Profile did not use the generated name'
grep -Fq '#B2B-HC-ARC' clients/renamed/share-link-route-chain.txt ||
    fail 'Node ID change did not refresh exports'
reject route node-label exit:local Master ARC
sh ctl route node-label exit:remote 'Archive exit'
sh ctl user link renamed chain | grep -Fq '#B2B-HC-ARC' || fail 'Renaming removed the short ID'
sh ctl user subscription renamed > "$work/subscription-with-node-ids"
cmp "$work/subscription-before" "$work/subscription-with-node-ids" || fail 'Node IDs changed the subscription URL'
sh ctl route node-label exit:remote 'Archive exit' ''
sh ctl user link renamed chain | grep -Fq '#%43%68%61%69%6E' || fail 'Clearing the short ID did not restore the route name'

# An explicit account selection grants the remote route, even when the
# account was created after the exit's default membership was configured.
sh ctl user add afterexit >/dev/null
reject user link afterexit remote-direct
ROUTE_ACCESS=on sh ctl user routes afterexit remote-direct
sh ctl user link afterexit remote-direct | grep -Fq '@exit.example.com:443#' ||
    fail 'Explicit access did not grant the remote exit'
sh ctl user available-routes afterexit > "$work/afterexit-routes"
grep -Fxq remote-direct "$work/afterexit-routes" ||
    fail 'Available routes omitted the explicit remote exit'
[ "$(wc -l < "$work/afterexit-routes" | tr -d ' ')" = 1 ] ||
    fail 'Explicit access exposed an unselected route'
test -s clients/afterexit/share-link-route-remote-direct.txt || fail 'Explicit grant did not create an export'

python3 - "$work/ready" <<'PY' &
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
class Controller(BaseHTTPRequestHandler):
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path == '/session':
            self.send_response(200)
        elif self.path == '/setup/routes' and data == {'action':'remove','id':'chain'}:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'removed-via-controller\n')
            return
        else:
            self.send_response(400)
        self.end_headers()
server = HTTPServer(('127.0.0.1', 8090), Controller)
Path(sys.argv[1]).touch()
server.serve_forever()
PY
controller_pid=$!
trap 'kill "$controller_pid" 2>/dev/null || true; rm -rf "$work"' EXIT
for attempt in 1 2 3 4 5; do
    [ ! -f "$work/ready" ] || break
    sleep 1
done
[ -f "$work/ready" ] || fail 'Controller fixture did not start'
STACK_PANEL=on sh ctl route remove chain > "$work/remove-via-panel"
grep -Fxq removed-via-controller "$work/remove-via-panel" || fail 'Panel-enabled ctl bypassed the route controller'

printf 'PASS: generation, migration, users, rollback, lifecycle and external mode\n'
