# Exit nodes

## Install a managed exit

On a dedicated Debian or Ubuntu VPS with systemd, point a DNS hostname to its public IPv4 address. Allow inbound TCP 80 and 443 for the public Caddy listener and certificate issuance, and the selected WireGuard UDP port between nodes. TCP 17442 is the default mTLS gateway port. The native gateway listens on the host's IPv4 interfaces and requires an enrolled route certificate. Allow that port from the preceding relay; website ports are separate. The public HTTP ports and the loopback engine ports must be free.

The private link accepts UDP 443 or a port from 1024 to 65535. UDP 443
must be free on the host; TCP 443 for websites is a separate socket. An HTTP/3
or Hysteria listener already using UDP 443 conflicts with WireGuard on that port.
Before changing an existing link to 443, update the controller and every adjacent
agent to a release that supports it. Older agents reject both a local link port
and a peer endpoint below 1024. Preserve registration files, WireGuard keys and
route IDs, and verify fresh handshakes and route checks after a port change.

1. In Setup, select **Add node**, choose **Exit** (or **Relay and exit**), enter the public address and hostname, and select the allowed users.
2. Copy the install command and run it as root on the VPS. The command obtains the controller's node image, installs system dependencies if needed, and starts the native agent through systemd. The Go agent creates its private issuer, gateway identity, Caddy configuration, authorization and UoT engines. Caddy obtains the public TLS certificate automatically. The installation waits for a verified local TLS listener and applied policy.
3. Use **Check → Refresh node status** in Setup and add a direct route. The hostname is filled from the registration. Use **Enable all protocols** on a native direct route to publish VLESS with REALITY, Trojan and Hysteria 2 as well as Naive Proxy. For a relay route, choose the order of the managed relays and the new exit, and select all protocols. Setup creates the adjacent private links and checks HTTPS and UDP through each public profile before publication.

Allow the controller-assigned public TCP and UDP entry ports on the chosen ingress host. Multi-protocol relay routes reserve two additional ports on each relay. REALITY uses TCP and Hysteria 2 uses UDP on one port, while Trojan uses a separate TCP port. On relayed routes, Xray TCP engines bind to loopback and Hysteria binds to the private WireGuard address. Intermediate TCP traffic shares the route's Naive transit port; its listener restricts connections to the preceding node. The extra TCP ports remain reserved to preserve existing profiles, but intermediate relays no longer need to listen on them.

The native service is `orem-node-<id>.service`. Use `systemctl status orem-node-<id>` and `journalctl -u orem-node-<id>` to inspect it. The agent stores its registration, policy, keys and Caddy certificate state under `/opt/orem/nodes/<id>`. Executables are staged together under `releases/<digest>`, and the service executable is switched only after the complete release is present. Repeating the install command with the same registration and image is idempotent. Running it with a new image activates the new release, waits for local policy and TLS readiness, and restores the previous executable if activation fails. The registration, WireGuard identity and all route IDs are preserved. Keep the existing `registration.json` when updating an enrolled agent.

The agent restores the last committed policy before contacting the controller and retries local recovery on every reconciliation interval. Unapplied signed candidates remain separate from the policy consumed by the authorizer. A failed component is restarted locally. An unavailable controller delays new policy changes and telemetry delivery, while existing routes retain their committed configuration.

### TCP and UDP transport migration

Agents advertise support for the shared `orem-stream/1` mTLS service selector
and signed TCP-peer filtering.
An existing route stays on its previous transport while any participant lacks
that capability. Once all participants support it, the controller prepares
public TCP transit endpoints from exit towards entry. Before replacing a
listener, its agent checks that the next TCP endpoint is reachable. Transit
relays retain the old downstream until the entry acknowledges its authenticated
end-to-end preflight. Xray TCP forwarding switches only after that acknowledgement.
The exit's signed policy admits the preceding relays' public and private IPs
before allocating gateway connection slots or starting TLS. Keep the
exit gateway port and each intermediate route's transit TCP port reachable
from the preceding node; an upstream firewall must allow these connections.
OREM does not edit the host firewall or the existing website's ingress.

Route IDs, enrollment generations, client-facing ports, credentials, REALITY
keys and subscription tokens are retained. The change is derived from existing
reservations; do not delete and recreate routes. Listener and Xray binding
changes can require clients to reconnect during cutover. TCP engines move to
loopback; the old WireGuard interface is retired only when no remaining route
needs its UDP links or the old transport. Hysteria's direct public profiles do
not require an inter-node WireGuard link.

For an existing deployment, use this order:

1. Back up the controller's `.env`, `.state`, signing keys and overrides, and
   each node's complete `/opt/orem/nodes/<id>/` directory. Keep previous images
   and release directories until the rollout is verified.
2. Update the controller panel first with `scripts/update-controller.sh <full-commit-sha>`.
   This does not update the master's native agent. Confirm that Setup still
   shows the same registrations and routes and that subscription URLs are unchanged.
3. Before updating agents, allow the existing exit gateway TCP port and each
   intermediate route's transit TCP port from its preceding relay. Do not
   change public entry ports or delete WireGuard links during the rollout.
4. In **Setup > Updates**, select that published release and update one
   non-master exit as a canary. Check its reported version and applied policy,
   direct traffic and existing relay routes before continuing.
5. Update the remaining nodes sequentially. The Setup queue places the
   controller's own native exit last when its exit hostname matches the
   controller's public hostname. Otherwise select that node in a separate,
   final operation. For manual updates, proceed from non-master exits through
   transit relays towards entries, then update the master's native agent.
   Mixed-version paths retain their old transport; the controller stages the
   final TCP cutover once every participant supports it.
6. Confirm every selected node reports the release and has acknowledged its
   current policy. Run route checks, test each published protocol, and verify
   unchanged route IDs, credentials and subscription URLs. Do not re-register
   nodes or recreate routes. Existing client connections may need to reconnect.

After the new policy is committed, incompatible downgrades are rejected before
activation. Failed activation still rolls back to the previous compatible
release. Do not manually roll back just the controller after agents have
migrated; recover controller and node state as a coordinated operation.

A TCP-only chain must also work without `orem0`. For an isolated
failure test, drop the exit's WireGuard UDP port, verify HTTPS and UDP-over-TCP
through Naive and HTTPS/UDP through VLESS and Trojan, then restore the rule and
verify Hysteria recovery. Never run this failure test on production routes.

## Update enrolled nodes

GitHub Actions publishes the tested Linux AMD64 images to GHCR after both the
stack and WireGuard integration jobs succeed. The image tag is the full Git
commit SHA. The publish job summary lists the corresponding image digests.
Anonymous pulls require a public node package. For private registries,
authenticate the controller and enrolled hosts as described below.

Once an upgrade-capable release is installed, an enrolled node can update
locally with its existing executable:

```sh
sudo /opt/orem/nodes/<id>/orem-node upgrade <commit-sha> -digest sha256:<image-digest>
```

The `-digest` argument pins the published image. Omitting it resolves the
full commit tag from the node's configured trusted registry. On a host with one enrolled node, the executable
can be linked into `/usr/local/bin/orem-node` for use as `orem-node upgrade`.
On hosts with multiple nodes, pass `-node <id>` explicitly.

For example, after the first upgrade on a single-node host:

```sh
sudo ln -s /opt/orem/nodes/<id>/orem-node /usr/local/bin/orem-node
sudo orem-node upgrade <commit-sha> -digest sha256:<image-digest>
```

Keep `ENROLLMENT_IMAGE=ghcr.io/keshon/orem-node:<commit-sha>` in the controller
configuration for new nodes. Existing nodes always reuse their own registration.
The controller's panel, Caddy and authorizer images are published under the
same commit tag as `orem-panel`, `orem-caddy` and `orem-auth`.
Use [the controller update script](running.md#update-the-controller) to update
all three existing Compose services together, retaining state and rolling back
all three on failure. Its native master agent is upgraded separately through
Setup or the node upgrade command.

### Preparing for a release without Xray

Older exit installers require `orem-xray` in the candidate image. Upgrade
the controller and all agents to the transition release while it still ships
that file. In Setup disable REALITY and Trojan, resolve any empty subscription
warnings, and wait for every node to acknowledge its policy. Test Naive and
Hysteria routes and refresh a client subscription before proceeding.

The transition agent recognizes the `naive-hysteria-v1` capability of a future
two-protocol release. It refuses that release while the active signed policy
still contains Xray listeners or extra TCP forwards. Keep the transition image
and controller backup for recovery. This step leaves stored route metadata
and client credentials intact.

For an older release that does not recognize `upgrade`, bootstrap once as
root with the tested image, using its published digest:

```sh
version=<full-commit-sha>
digest=sha256:<published-node-image-digest>
id=<existing-node-id>
image="ghcr.io/keshon/orem-node@$digest"
scratch=$(mktemp -d)
trap 'rm -f -- "$scratch/node"; rmdir -- "$scratch"' EXIT
docker pull "$image"
docker run --rm --network none --entrypoint cat "$image" /usr/local/bin/route-relay > "$scratch/node"
chmod 700 "$scratch/node"
"$scratch/node" upgrade "$version" -node "$id" -digest "$digest"
```

The command retains the original registration, node token, route and
subscription identities, WireGuard keys, policy state and TLS data. It stages
the entire release before switching the service. On activation failure it
switches back, restarts the previous service and checks signed policy readiness.
Keep previous release directories and the activation journal until recovery is
complete. Existing tunnels may reconnect during restart.

For centralized updates, open **Setup > Updates**, choose a published release
from the configured registry and select enrolled nodes. Setup resolves the node image digest
automatically. The queue runs independently of the browser. The controller places
its own native exit last and issues exactly one signed upgrade at a time.
Each node launches a separate systemd upgrade worker and reports the result
through its authenticated policy poll. The controller persists the queue and
advances only after the previous worker reports success and the running node
reports the requested version. A failed activation halts the queue. An offline
node pauses progress until it reconnects. Node details show the running short
commit SHA, and older agents show an unknown version until bootstrapped.

### Use a different container registry

The default upgrade repository is `ghcr.io/keshon/orem-node`. To use another
OCI Distribution registry, set `OREM_NODE_IMAGE` in the controller `.env`
to the full repository name without a tag or digest. For example:

```env
OREM_NODE_IMAGE=docker.io/example/orem-node
ENROLLMENT_IMAGE=docker.io/example/orem-node:<commit-sha>
```

Public registries require no login. For private registries, configure
`OREM_REGISTRY_USERNAME` and `OREM_REGISTRY_PASSWORD` on the controller, and
log in to the same registry as root using `docker login` on each agent host.
If the registry's Bearer token endpoint has a different host, set
`OREM_REGISTRY_TOKEN_HOST` to that exact host. Docker Hub's token endpoint is
recognized automatically. Use a valid HTTPS registry certificate.

New native registrations pin the configured repository. Existing registrations
without `upgradeRepository` continue using the default GHCR repository. First
upgrade older agents through GHCR using the bootstrap command above. Once all
selected nodes support configurable registries, back up each private
`registration.json`, set `upgradeRepository` to the new repository and restart
its `orem-node-<id>` service. Preserve the other registration fields and state.
Update the controller setting and restart its panel. Setup accepts updates only
for nodes that advertise the configured trusted repository. The signed upgrade
target contains the repository and digest, and the node checks that the
repository agrees with its local registration before downloading anything.

CI defaults to GHCR. To publish the same four image targets to another registry,
set the repository Actions variables `OREM_PUBLISH_REGISTRY`,
`OREM_PUBLISH_IMAGE_PREFIX` (for example `docker.io/example/orem`), and
`OREM_PUBLISH_USERNAME`, plus the `OREM_PUBLISH_TOKEN` secret. The workflow adds
`-node`, `-panel`, `-caddy`, and `-auth` to the configured prefix.

### Existing Traefik

Choose **Existing Traefik** for a node that already has a Docker-based Traefik ingress. The installer discovers the running container, its published HTTP and HTTPS entrypoints, its Docker bridge gateway and its watched, bind-mounted file-provider directory. It supports entrypoints and file-provider settings configured by Docker environment variables or command flags.

The native exit binds its Caddy ingress to the bridge on TCP 28480 and 28443. The installer adds one `orem-<id>.toml` file to Traefik's dynamic directory. Ordinary HTTP requests reach Caddy for redirects, while HTTPS and NaiveProxy CONNECT remain encrypted through TCP SNI passthrough. Caddy obtains and renews the exit certificate using TLS-ALPN-01 through public TCP 443, forwarded to TCP 28443. It disables HTTP-01 in this mode, leaving Traefik's HTTP-01 handler and the other sites' certificate issuance unchanged. The chosen mTLS gateway and engine ports must be free. Repeating the command verifies and reuses the same dynamic file.

No HTTP `allowACMEByPass` setting or shared challenge router is required. If Traefik itself uses an ACME TLS challenge resolver, enable `entryPoints.<https-entrypoint>.allowACMEByPass=true` in its static configuration and recreate Traefik first. For example, with an entrypoint named `https`, use `TRAEFIK_ENTRYPOINTS_HTTPS_ALLOWACMEBYPASS=true`. The installer detects an enabled TLS challenge without this setting and stops before publishing its route. Traefik configurations supplied through flags and environment variables are supported. HTTP-01-only resolvers need no change. See [Traefik ACME passthrough](https://doc.traefik.io/traefik/v3.7/reference/install-configuration/entrypoints/#allowacmebypass) and [Caddy ACME challenge options](https://caddyserver.com/docs/caddyfile/directives/tls#acme).

The hostname must reach this server directly on TCP 443 with SNI and ALPN intact; a CDN that terminates TLS cannot forward the TLS-ALPN challenge. Externally supplied certificates (`tlsDir`) retain their existing file loader and do not enable Caddy ACME. Dedicated exits retain their default ACME challenge selection.

The public hostname must point to the host before installation. If the Traefik file provider is absent or ambiguous, the installer reports the configuration error before publishing. See [Caddy alternate ports](https://caddyserver.com/docs/caddyfile/options#http-port) and [Traefik file provider](https://doc.traefik.io/traefik/reference/dynamic-configuration/file/).

The following sections cover legacy Compose deployments and their policy
registration. New managed hosts use the native installer described above.

## Exit policy replication (legacy)

An exit can consume a signed registry from a master and keep authorizing
traffic if the master is unavailable. On new CONNECT requests, the authorizer
verifies the installed policy with the pinned controller public key and node ID.
Run the existing stack with
`deploy/exit/node-policy.compose.yaml` as an explicit Compose overlay on
a **dedicated exit** with its own empty state directory and no panel. The node
agent owns that exit's registry. Do not edit users locally after the agent
has been enabled.

The Go command has three modes:

- `publish` signs a node-specific registry using an Ed25519 key. Use a
  strictly increasing version and publish to a private file. The registry
  contains proxy credentials and route grants. Subscription tokens are
  removed before signing.
- `serve` serves one signed snapshot at `GET /policy` over TLS. Set
  `EXIT_NODE_TOKEN` to a separate random value for each node. A node
  acknowledges its applied version on its next poll. The publisher logs
  acknowledgements.
- `sync` polls the HTTPS endpoint, checks the signature and node ID, and
  atomically applies newer state. It refuses to roll back to an older
  version. The last signed state can repair an interrupted local install
  even while the master is unavailable.

On the exit, set `EXIT_NODE_ID` and `EXIT_NODE_POLICY_URL` for Compose.
Keep the pinned hex Ed25519 public key in
`data/node-policy/public.key` and the bearer token in `.env.node` with
mode `0600`. If both Compose settings are also in `.env.node`, pass
`--env-file .env --env-file .env.node` to Compose. Keep the signing private
key on the master. The node
container needs outbound HTTPS. It has no Docker socket or published port.

## Panel registration and automatic publication

Start the panel with `deploy/exit/master-policy.compose.yaml` as an overlay,
or with `-exit-policy-key` pointing to its master signing key. The overlay
reads `data/node-policy/signing.key` from the master checkout.
In the panel, open **Setup → Add node → Exit** and select the users
whose credentials this exit should receive. The same action is available through
`POST /setup/exits/{id}` and a JSON body such as `{"users":["alice"]}`.
The panel returns a dedicated bearer token once and the pinned public key.
The selected account's stable login survives a rename.

Proxy only `GET /exit-policy/{id}` to the panel on the public HTTPS
listener. Keep `/setup/exits/` behind the existing admin boundary.
The node polls the policy URL. The panel reads the latest registry on each
authorized poll and advances the signed version only when relevant access
data changed. `GET /setup/exits/{id}` reports the latest version the node
acknowledged. Exit ID and user selection are set at registration. Re-enrollment is not yet available.

Attach the registered exit in **Setup → Add direct route**. Select the
node and enter its public hostname. The NaiveProxy profile appears in **Share → Profile** and in the subscription for users who can use that route and
were selected during registration. Select a node in Setup and use
**Rename node** in its drawer to change its display name. Existing profile
URLs and subscriptions keep their IDs.

Direct routes use the default protocol ports. Relay routes to managed exits
carry NaiveProxy HTTPS and UDP over TCP.

## Headless NaiveProxy exit

Use [the managed exit Compose file](../deploy/exit/managed/compose.yaml) on a
dedicated exit host. Register it from **Setup → Add node → Exit** on the
master. Save the settings and public key on the exit, using
[the environment example](../deploy/exit/managed/env.example) for the file
paths and listener settings. Keep the token file private.

On a new exit, **Copy install command** writes the registration and
starts Compose from the checkout. Adjust the TLS directory and bind address
in the command for that host. Reusing the same registration preserves the
named state volume. The installer refuses to overwrite a different
registration.

Place the exit hostname's TLS certificate chain and key in the configured
TLS directory as `cert.pem` and `key.pem`. The NaiveProxy listener binds to loopback on TCP 443 by default. Set
`EXIT_BIND` to the exit's serving IP for a public deployment.

From the checkout:

```sh
docker compose --env-file /srv/proxy-exit/.env.node \
  -f deploy/exit/managed/compose.yaml up -d --build
```

The `state` volume holds the last signed policy. Keep it across upgrades.
The exit agent installs the signed registry for Caddy authorization.
A private sing-box listener handles UDP over TCP. View the applied policy
version on the master.

## Send a relay route to a managed exit

On the exit host, set `ENROLLMENT_GATEWAY_NAME` in the node's env file to
the hostname in its direct route. Allow TCP `EXIT_RELAY_PORT` (default
17442) to the exit.
Initialize the exit's private relay CA and add the relay overlay:

```sh
ENROLLMENT_GATEWAY_NAME=exit.example.com sh ctl prepare-pki
docker compose --env-file /srv/proxy-exit/.env.node \
  -f deploy/exit/managed/compose.yaml \
  -f deploy/exit/managed/relay.compose.yaml up -d --build
```

Keep the existing `state` volume, `.state/relay-enrollment` and the
`data/relay-*` directories across upgrades. The gateway renewal service
maintains the gateway certificate and private CA. Its optional alert
settings are read from `.env.alerts` in the checkout.

Once the exit acknowledges the signed gateway policy, open **Setup → Add
node → Relay for a new route** and select it. Copy and run the commands on the
relays, then save the route. The panel verifies the entry against the
selected exit. The exit picks up policy changes on its next poll. Access
requires both the user's route grant and inclusion in that exit's
registration.

To move existing paths, select their shared relay in the Setup graph and
choose **Reconnect**. Review the current and proposed paths. The selected
relay becomes the final hop before the new exit, so the preview includes
every path through it. Prepare the replacement entry using the commands
in the review. An entry behind Traefik can serve the new TLS hostname on
the same port alongside the old hostname. Intermediate relays use a
separate TCP transit port for the new path.

**Apply** prepares policy for the selected exit while the current paths
continue to serve. The master waits for the exit to acknowledge the
signed version and checks that each public entry reaches the installed
route policy. It then saves the reviewed routes and updates the profiles.
If preparation times out, the current paths stay in place.

The change preserves route IDs, user access and subscription URLs. Refresh
the subscription to pick up the new TLS hostname. Existing clients that
still use the previous profile can lose access on their next connection.

From the master host, `sh ctl node list` reads the same inventory as Setup.
Run `sh ctl node review HOP EXIT [TRANSIT_PORT]` to get the affected paths
and their revision, then pass the same values and revision to
`sh ctl node apply HOP EXIT TRANSIT_PORT REVISION`. Use `0` for the
transit port to preserve configured ports. Both entry points use the
same local panel controller and wait for the same acknowledgement.

If a previous enrollment on the destination has lost its key volume,
use **Replace inactive key** in the reconnect review. The invitation is
bound to the old key and does not change it until redemption. The issuer
checks the destination policy both when issuing and when redeeming the
invitation. An active or prepared route on that destination cannot be
re-keyed through this flow. The replacement command uses a new volume.
While a replacement invitation is pending, the entry cannot move into
service with the old key. Issuing another replacement supersedes the
previous invitation.
If an obsolete candidate advertises the same TLS hostname on the entry,
stop that candidate before starting the replacement.

`sh ctl node replace-key HOP EXIT PORT REVISION ROUTE` issues the same
single-use invitation from a reviewed plan. It prints a private token.

## Manage an enrolled relay entry

Select the entry in Setup and choose **Register relay**, or run
`sh ctl node register-relay ID ROUTE UPSTREAM` on the master. Use the
upstream already configured on the entry. The master issues a separate
node token and the same pinned signing public key used for exit policies.

Use the updated route-relay image. Save the signing key as
`node-policy.key` in the entry's key volume and pass the supplied
`NODE_POLICY_*` environment settings to that entry container.
`NODE_POLICY_STATE` must point to a writable directory on that volume.
The node polls the master and retains its last applied snapshot there.
Restart the entry once to enable the settings.

Use **Change upstream** in Setup or
`sh ctl node upstream ID EXPECTED UPSTREAM` to publish a new address.
The relay verifies TLS against its enrolled gateway identity before
switching new connections. The original gateway name, certificate
identity and client profile stay in use. The node acknowledges the
change after persisting it and switching; its drawer shows active and
pending upstreams. Use **Reconnect** for changes to the route itself.

In Reconnect, choose **Prepare identity on relay** for an online managed
entry. After `ctl node review`, use
`sh ctl node prepare-identity HOP EXIT PORT REVISION ROUTE` to deliver
the target's invitation to an online managed entry. The entry generates
its private key, stores the new certificate in a separate directory and
checks TLS to the target gateway before acknowledging preparation.
Setup displays the prepared destination. The same listener can now
forward both TLS hostnames. Existing connections stay on their original
path. Apply checks the prepared identity through the public entry before
publishing the route.

A new relay needs only the TLS hostname of its selected exit. If you plan
to move a running relay between exits on the same entry port, both names
need to reach it during the switch.

With standalone Docker, both hostnames reach the relay on the published
port. If Traefik owns that port, its TCP passthrough rule must match both
exact hostnames and send them to the same relay. When deploying a managed
entry, use **Additional TLS hostnames** to include planned destinations.
For an existing Traefik entry, update its routing configuration before
Apply. The relay has no access to the Traefik configuration.

### Publish a route through an additional managed port

For a new relay server, open **Setup → Add node → Managed relay**, enter its
public IPv4 address and reserve up to 32 contiguous TCP ports. Run **Copy
install command** on the relay as root with Docker available. Open the range
in the host firewall and any provider firewall. The installer stores the
registration under `/opt/dockers/naive-node-<id>` and publishes that range
on one container. Keep its state directory and registration files private.

In Setup, compose a route to a registered exit and select an advertised port
on each relay. A managed route can use up to eight distinct relays. Transit
nodes need a managed registration with a public IPv4 address. Each updated
managed agent can serve several routes on separate ports. Older agents
continue serving their single configured listener.

Choose **Prepare on relay**, then **Verify and publish** after the relays
apply their ports. The panel checks the public entry, sends
an HTTPS request and verifies a DNS response over UoT. It publishes the
route and updates subscriptions only after all three checks pass. Use
**Discard prepared entry** to release an unpublished port. For a published
route, remove any explicit user grants first, then use **Remove route**.
The agent releases that route's listener after its next policy poll.

For new protocol reservations, native agents report listening TCP and bound UDP
ports from their host network namespace. The controller excludes these ports,
including wildcard Docker publications, as well as existing OREM reservations.
Internal exit engines use ports 30000–30999. A port entered in the route form
is the relay entry port; it does not choose the internal exit engine ports.

Update the native agents before the controller when introducing port reports.
Without a fresh report from every node in a new protocol path, preparation stops
with an instruction to update the agent. Existing reservations, keys and running
routes are retained. If the socket tables cannot be read, allocation stops rather
than treating the host as empty.

Keep application publications outside OREM's engine and relay ranges. Port
reports are snapshots, not operating-system reservations: another service can
still bind a port between reporting and activation. OREM publishes the route
only after the nodes acknowledge their listeners and traffic checks pass.
If activation fails, keep the same draft for retry or discard its preparation;
do not remove unrelated application containers to free the port.


On a stack with the panel enabled, `sh ctl route remove ID` calls the same
local controller as Setup. If an exit has yet to apply the policy without
that route, retry removal once the exit catches up. The route is already
absent from subscriptions while the controller waits to retire its relay
identity and release the port.
