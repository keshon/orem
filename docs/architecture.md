# Architecture

OREM uses one controller and one native Go agent per managed host. Hosts can
serve as relays, exits, or both. The controller owns accounts, routes,
enrollment, signed policies, subscriptions and telemetry. The agent reconciles
local listeners, private links, certificates and protocol engines.

```mermaid
flowchart LR
    Controller["Controller · Setup and policies"]
    Client["Client"]
    RelayA["Relay agent"]
    RelayB["Relay agent"]
    Exit["Exit agent"]
    Internet["Internet"]
    Controller -.-> RelayA
    Controller -.-> RelayB
    Controller -.-> Exit
    Client -->|Public protocol entry| RelayA
    RelayA -->|TCP/mTLS or UDP/WireGuard| RelayB
    RelayB -->|TCP/mTLS or UDP/WireGuard| Exit
    Client -->|Direct| Exit
    Exit --> Internet
```

Naive Proxy uses Caddy, the Go authorizer, and sing-box for UDP over TCP.
Hysteria serves the optional UDP profile.
Relay agents carry Naive through one route-authenticated
TCP/mTLS stream from entry to exit. Intermediate relays forward that encrypted
stream to a fixed next hop and accept it only from the configured previous
node's public or private address. The exit selects a signed local service;
the Naive adapter injects its route-specific PROXY header. Native Hysteria datagrams use adjacent
WireGuard links and private UDP listeners. A WireGuard outage therefore does
not interrupt the route's TCP profiles, including Naive UDP-over-TCP.
Each exit receives route-specific credentials and only publishes a new route
after the controller has verified HTTPS and UDP for every selected protocol.
The saved signed policy allows agents to continue serving existing routes
while the controller is unavailable. Health checks and accumulated traffic
reports return to the controller independently of the data path.

Native exit policies include `tcpPeers`: the public and private IP addresses
of the immediately preceding relays, derived from staged paths and the saved
route catalog independently of WireGuard peers. The gateway verifies that
signed policy and rejects other source IPs before allocating a connection slot
or starting TLS. A missing, invalid or empty policy admits no peers. IP matching
does not replace mTLS certificate, enrolled-key, route and service checks.
Keep a host firewall as an additional boundary: this application check does
not prevent bandwidth or TCP-backlog exhaustion, and an allowed compromised
relay can still consume the shared connection pool. Legacy gateways without
an installed node policy require firewall restrictions on their gateway port.

Transport migration proceeds from exit toward entry. Until the entry confirms
its new mTLS listener after authenticated end-to-end preflight, transit relays
retain the old fixed downstream for TLS without the new ALPN. The new ALPN
uses the candidate TCP path. A failed candidate handshake therefore leaves
the established route available; this temporary dispatch disappears after
acknowledgement. Derived TCP endpoints are not saved as port reservations.

## Package map

Start at `apps/cmd/` for executable flags and `apps/internal/` for behavior.
Each multi-file package has an entry file named after the package.

| Task | Start here | Responsibility |
| --- | --- | --- |
| Serve the panel | `panel/panel.go` | HTTP routes, sessions, embedded assets and coordination of signed policy publication |
| Apply a change | `controller/controller.go` | Account and route transactions, publication and recovery |
| Register or upgrade nodes | `controller/fleet/fleet.go` | Registration records, listener ownership, installer commands and sequential upgrades |
| Plan a route | `controller/routing/routing.go` | Hysteria reservations, transit targets and persisted paths |
| Resolve an image | `imageregistry/imageregistry.go` | Registry authentication, version listing and manifest digests |
| Run a managed host | `agent/agent.go` | Enrollment, restoring state and applying signed policies across roles |
| Poll the controller | `nodepolicy/nodepolicy.go`, `poll.go` | Verification, installation and acknowledgements |
| Forward traffic | `relay/relay.go`, `managed.go` | Listener and UDP socket staging, activation and cleanup |
| Run an exit | `exitnode/exitnode.go`, `managed.go` | Process supervision, certificates and readiness |
| Configure Naive | `exitnode/naive/naive.go` | Caddy, authorizer and UDP-over-TCP process arguments and configuration |
| Run Hysteria | `exitnode/hysteria/hysteria.go` | Per-route processes, authentication and traffic counters |
| Configure the private network | `wireguard/wireguard.go` | Device lifecycle and peer configuration |
| Render subscriptions | `profiles/profiles.go` | Account grants, protocol selection and client links |

`registration.Config` is the installer contract. `fleet.Record` is the
controller's persisted record for either role. `enrollment` handles relay
identity invitations and renewals. Keep these identities separate when
changing registration or recovery.

During a managed update the agent stages relay sockets and prepares the
exit before committing the signed policy. It then activates listeners and
retires superseded exit processes. A failed candidate triggers restoration
from the last committed policy. The agent owns this ordering.

## Native node updates

CI builds a node image once, transfers the same image to the WireGuard
integration job and publishes it to the configured registry (GHCR by default) after both test jobs pass. The full
commit SHA identifies the release and the image digest pins the upgrade target.
The controller keeps a sequential queue in `.state/exit-policy/upgrades.json`.
A signed policy carries an upgrade instruction only to the current node.
A separate systemd worker pulls the image and invokes its installer using the
existing registration. The installer stages all assets before switching the
executable and restores the previous release on failed readiness. The next
node is selected only after the current node reports success, the requested
software version and an applied policy. Completed operation receipts stay on
the node to prevent repeated execution after controller recovery.

Update the controller before agents when introducing the signed TCP-peer
schema. Agents advertise both mTLS and peer-filter capabilities only when their
release is ready. Once the new policy is committed, an upgrade candidate must
report both capabilities before the installer changes the running release.
An incompatible downgrade is rejected; it does not automatically reconstruct
a WireGuard TCP path. The controller also rejects capability loss rather than
publishing an incompatible fallback policy. Failed initial installations still
use the existing release rollback mechanism.

## Naive Proxy ingress and legacy compatibility

```mermaid
flowchart TD
    Client["NaiveProxy client"]
    Entry["Entry relay"]
    Gateway["Exit relay gateway"]
    Caddy["Caddy · public TLS and CONNECT"]
    Internet["Internet"]

    Client -->|Direct via public ingress| Caddy
    Client -->|Relay profile| Entry
    Entry -->|Private mTLS, optionally via middle relays| Gateway
    Gateway -->|Client TLS and route identity| Caddy
    Caddy -->|HTTPS or UoT via sing-box| Internet
```

Caddy checks new CONNECT requests with the Go authorizer, which reads the
account registry. On managed exits it verifies the committed signed policy
against the pinned controller key and node ID for each new request. Browser
requests go to the configured site or bundled decoy.

```mermaid
flowchart TD
    CA["Private CA on the exit"]
    Issuer["Issuer"]
    Job["Go renewal service"]
    Entry["Entry certificate"]
    Gateway["Gateway certificate"]

    CA --> Issuer -->|Entry renews by HTTPS| Entry
    CA --> Job -->|Job replaces the certificate| Gateway
```

The direct and relay paths terminate public TLS at Caddy. Inside the relay path,
the private mTLS layer identifies the entry. Only the gateway and entries load
the private CA trust bundle. See the [CA rotation runbook](relays.md#automatic-private-ca-rotation).


Traefik uses a TCP HostSNI router for the configured hostname. It never terminates
that TLS connection. Caddy terminates TLS and provides the NaiveProxy padding
protocol through klzgrad's forwardproxy fork. An unauthenticated browser receives
the public site. A CONNECT with rejected credentials falls through to the
website handler without sending a proxy authentication challenge.

Bundled Traefik reads `traefik/dynamic/exit.yaml` and reaches Caddy over the
shared `proxy` network. It has no Docker socket mount, dashboard or certificate
resolver. Caddy manages the certificate. External mode leaves ingress discovery
to the existing Traefik and supplies Docker labels on Caddy. This Compose passthrough recipe uses TCP; native Hysteria 2 uses separate UDP
listeners.

The [decoy site](decoy-site.md) can serve static files or run as a separate
HTTP service on the shared network. Caddy handles CONNECT authorization before
its website handler.

## State ownership

The recommended controller checkout is `/opt/orem/controller/`. Native node
state and release files reside under `/opt/orem/nodes/<id>/`, independently
of the controller checkout. See the [directory layout](running.md#recommended-directory-layout).

| Path | Owner and lifetime |
| --- | --- |
| `.env` | Operator settings; created once, then edited by the operator |
| `.state/` | Controller state. The panel and `ctl` share the Go account and route logic. |
| `.state/users` | Account names, credentials, access status, subscription tokens and any per-user route grants |
| `.state/exit-policy/` | Node registrations, signed policies, link and engine reservations, upgrade queue and controller traffic ledger |
| `.state/live-auth` | Records a successful startup with live authorization |
| `.state/deployed-mode` | Last successfully started mode; removed by `down` |
| `clients/` | Private exports generated by `ctl` from the account registry and `.env` |
| `data/` | Persistent service storage mounted by Caddy |
| `data/caddy/` | Caddy certificate keys, ACME account and renewal state |
| `data/config/` | Caddy runtime configuration storage |
| `deploy/exit/site/` | Operator-owned public files |
| `traefik/dynamic/` | Bundled ingress routes and optional operator-owned file routes |
| `/opt/orem/nodes/<id>/` | Native agent identity, binaries, active policy, engine state and traffic counters on each managed host |

Private files use restrictive POSIX permissions when generated on Linux. Caddy
runs as container root with `NET_BIND_SERVICE` and `DAC_OVERRIDE`; the latter
allows it to write owner-only certificate directories belonging to the
deploying host user. The authorizer has a read-only mount of `.state/`
and shares a private network with Caddy. Traefik retains only `NET_BIND_SERVICE`. In the default stack, only Traefik
publishes host ports. The Caddy admin endpoint is disabled and its liveness
endpoint listens on container loopback. Website access logging is not enabled;
Caddy HTTP error logs are excluded following upstream's example. Operational
logs and public certificate records can still reveal deployment information.

The forward proxy requires authentication and denies local/private destination
ranges in its ACL, including cloud link-local metadata addresses. This is not an
egress firewall or tenant isolation boundary. Only give credentials to trusted
users. Keep private files outside `deploy/exit/site/`.

The Go `stackstate` and `profiles` packages own the registry, migration from
the old credential format, user changes and client exports. `ctl` provides the
deployment and publication commands, shared with the panel.
Under the deployment lock, a mutation prepares exports before publishing the
registry with an atomic rename. If publication fails, the previous registry
remains active and the command attempts to restore its exports.

Caddy checks each new CONNECT with the Go authorizer on the exit server.
The authorizer opens the current registry for each request. It runs independently
of the optional admin panel, so restarting or omitting the panel leaves tunnel
authorization available. An accepted tunnel
can continue after its credential is disabled or revoked. If the authorizer is
unreachable, new tunnels fail closed while existing tunnels and the site
continue. A relay preserves the client TLS stream to the exit. With
[authenticated ingress](relays.md#authenticated-transport), Caddy
assigns the route ID from its listener and the authorizer checks the user's
grant for that route. There are no
per-user quotas, expiry dates or device limits.

An IP block affects every protocol sharing that IP. Traefik does not change this
failure domain. The default deployment provides one endpoint. The [optional TCP relay](relays.md)
adds a second path to the same exit.
