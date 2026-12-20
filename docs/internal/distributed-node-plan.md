# Distributed OREM development plan

Status: accepted design, implementation in progress. The operating guides describe the currently supported release. This plan records the target behavior and acceptance gates.

## Existing implementation

| Source | Reuse |
| --- | --- |
| OREM | Setup and Users, subscriptions, signed policies, local restoration, enrollment, certificate rotation and managed multi-hop NaiveProxy. |
| `3xui-xray-stack` | Xray provisioning, account reconciliation and client export experience. |
| `3xui-reality-stack` | REALITY, Trojan and Hysteria 2 configuration, deployment reviews, recovery, diagnostics and compatibility checks. |
| Earlier OREM revisions | Route-scoped engine implementations and TCP/UDP chain, revocation and WireGuard pilot fixtures. |

Use the existing OREM repository as the implementation baseline. The older stacks supply implementation references during migration. The controller becomes the sole authority for the managed fleet.

## Decisions

OREM owns the control plane, graph, accounts, routing policies and subscriptions. One headless agent per traffic host reconciles signed desired state and runs the required relay and exit capabilities. A controller may also host an exit. Existing routes run from durable local state while the controller is offline. An offline node cannot acknowledge a new revocation, so the controller exposes its last applied revision and freshness. A controller backup preserves keys, account identity, route IDs and subscription tokens. Replicated control and subscription availability are later work.

The controller, CLI and agent share Go domain operations. Migrate shell business logic into Go in verified increments. `ctl` eventually launches the compiled Go CLI only. Keep the existing command and state compatibility during migration. The UI remains the current OREM graph and Users page.

A route is an ordered list of node IDs ending at an exit. It owns a stable ID and access policy and may expose several independently verified protocol profiles. A profile holds the protocol, credentials and public endpoint. A listener is identified by its node, address, transport and port. The same node may host multiple listeners, including both relay and exit capabilities. No implicit routing through another exit or public fallback is permitted. Preserve existing client TLS handshakes and route-specific authorization.

## Vocabulary and package boundaries

Use the same vocabulary in Go, the API, CLI, persisted state and Setup. IDs are stable machine identities. Labels are editable display names. An existing wire field or storage name may survive until its compatibility migration is complete, but new contracts use the canonical terms.

| Term | Meaning |
| --- | --- |
| Controller | The authority that edits desired state, issues signed policies and publishes subscriptions. |
| Node | A registered traffic host with a stable identity, address inventory and capabilities. |
| Agent | The process reconciling desired state on one node. |
| Relay | A capability that forwards traffic to the next hop without interpreting the end-user protocol. |
| Exit | A capability that terminates the client protocol, enforces access and forwards to destinations. |
| Route | An ordered sequence of nodes ending at an exit, referenced by a stable route ID. |
| Hop | One node's position in a route, including its assigned listener. |
| Listener | A socket bound to a specific local address, transport and port, with an explicit owner. TCP and UDP are distinct sockets even at the same port number. |
| Transport | The TCP stream or UDP datagram path between nodes. |
| Ingress | The boundary accepting a public or private connection and assigning it to the correct listener and route. |
| Engine | An upstream implementation of a client protocol, managed through a Go adapter. |
| User | An account identity, independent of login name and protocol. |
| Grant | A user's permission to use a route. |
| Profile | A client configuration for one user, route and protocol. |
| Subscription | A stable URL and the set of ready profiles visible to that user. |
| Policy | Desired configuration and access rules for a node. |
| Snapshot | A serialized and signed revision of a policy. |
| Applied revision | The version actually restored or activated by an agent. |
| Reconciler | The agent's loop that compares and applies desired state, with retry and acknowledgement. |
| Health | Observed node, listener, engine or route readiness, with a timestamp and vantage point. |

The target package map follows ownership. Existing packages migrate as features are refactored. The first increment establishes `cmd/node`, `internal/agent`, `internal/transport`, `internal/relay` and `internal/exitnode`. The last two retain the existing responsibilities during migration. Do not create empty packages or move unrelated code for naming symmetry.

```text
apps/
  cmd/
    orem/              CLI entry point
    controller/        controller entry point
    node/              node agent entry point
  internal/
    controller/        controller composition and lifecycle
    users/             accounts, credentials and grants
    routes/            route model, validation, plans and publication
    nodes/             node inventory, enrollment and capabilities
    policies/          signed snapshots, versions and verification
    subscriptions/     client profiles and feed rendering
    telemetry/         health, probes and aggregated counters
    agent/             node reconciliation and lifecycle
    transport/         opaque TCP streams and UDP datagrams
    ingress/           listener bindings and ingress integration
    engines/           engine lifecycle coordination
      naive/           Caddy forwardproxy and UoT integration
      xray/            Xray API and REALITY/Trojan configuration
      hysteria/        Hysteria authentication and traffic API
```

The controller composes domain packages. The agent composes transport, ingress and the engines it needs. Domain operations own their state and I/O explicitly. Keep small interfaces at real engine or storage substitution boundaries. Use ordinary constructors or a direct selection function for engine creation. A later standalone Trojan adapter belongs under `engines/trojan/` if the integration proves preferable. The CLI and web API call the same Go operations. No business rules belong in shell, UI templates or duplicated CLI handlers.

## Failure semantics

| Condition | Required behavior |
| --- | --- |
| Controller unavailable | Existing node listeners and grants continue using durable applied state. Subscription updates wait for controller recovery or a future replicated feed. |
| Relay or exit reboot | Restore applied listeners, keys and policies before reporting readiness. |
| One path unavailable | Other configured paths continue. The client can select another ready profile. |
| Candidate invalid or unready | Keep the prior healthy configuration and report the failing node, revision and step. |
| Policy update not acknowledged | Display the affected node as pending or stale. |
| Controller lost | Recover the authoritative state, signing identity and subscription URLs from encrypted backup. |

With nine hosts available, start with one controller, one exit and two relays on spare ports. Add the remaining traffic hosts only after the pilot gates pass. Further exits and relays use the same registration and route workflow. Swarm and distributed routing systems inform the desired-state and failure-boundary design. A consensus cluster or a distributed hash table is unnecessary for the initial single-writer controller.

## Runtime choices

| Client protocol | Initial engine | Public transport |
| --- | --- | --- |
| NaiveProxy | Existing Caddy forwardproxy and sing-box UoT | TCP/HTTPS plus UoT |
| VLESS + REALITY + Vision | Xray-core | TCP |
| Trojan | Xray-core | TCP/TLS |
| Hysteria 2 | Official Hysteria | UDP/QUIC |

The first release may share Xray between REALITY and Trojan. Evaluate a separate Trojan runtime after the complete route and user lifecycle is proven. An all-sing-box runtime is a separate comparison candidate, subject to client compatibility, live user reconciliation and UoT tests. Use upstream implementations and pinned versions. Keep runtime differences behind small Go interfaces at actual substitution boundaries.

Use Caddy for HTTP, certificates and NaiveProxy on dedicated hosts. Use the existing Traefik ingress integration on shared hosts. Detect occupied TCP and UDP sockets before planning. A relay needs only the components its assigned listeners require. Keep HTTPS administration and subscriptions independently reachable from traffic engines. Preserve valid certificate chains and test renewal from actual clients. Separate port allocation is a staging option; public port choices require testing from real client networks. Do not infer filtering resistance from an HTTPS probe or a port number. Retain proven existing public endpoints during migration.

## Transport and agent

- Retain the existing TCP mTLS entry-to-exit identity and local persisted policy. The shared transport owns byte copying, connection limits and half-close behavior. Route authentication, certificate renewal and protocol handling belong to their existing owners.
- Introduce a common agent lifecycle for restoring local applied state, receiving signed revisions, applying changes and acknowledging only successfully installed configurations. Keep candidate and active revisions distinct. Partial failures retry without replacing healthy listeners.
- Evaluate privately authenticated UDP forwarding independently. Start with the historical WireGuard peer-link pilot from `e67b9ae`, where a 1360-byte tunnel MTU passed Hysteria 2. Compare another authenticated datagram transport if WireGuard proves unavailable or unsuitable on an intended link. Preserve UDP datagram boundaries, MTU, return path, bounded session state and route isolation. Never tunnel Hysteria's native QUIC through a TCP stream. Select the transport only after throughput, loss, filtering and recovery tests on representative hosts. No custom cryptography.
- For a new route, stage the destination and transit listeners first, then the entry. Probe through the public entry, including UDP and expected exit identity, before publishing. Retain the previous route revision until cutover succeeds. Remove only resources exclusively owned by the retired route. Retry operations from durable state and report the failing node and step.

## First transport experiment

The node executable includes a dedicated `udp-transit` pilot mode. It forwards opaque datagrams to a fixed private peer and limits simultaneous UDP sessions. It neither creates private links nor publishes routes. On preconfigured isolated peer links, bind one listener per route and forward to the next peer's private listener. The final target is a private Hysteria listener. Only the entry has a public bind. The host firewall and WireGuard peer configuration own link authentication and isolation, as in the earlier pilot. Do not expose a transit listener directly to the internet. This mode is for the transport acceptance experiment. Managed allocation of TCP and UDP sockets, peer provisioning and publication remain delivery work.

The reproducible Linux test `tests/wireguard_transport.py` uses isolated network namespaces and the official Hysteria 2 binary (tested version 2.14.0). It proves authenticated HTTPS and UDP through two Go UDP relays and two WireGuard links at MTU 1360. It also checks that the missing middle relay cannot be bypassed and traffic resumes after restoration. These are isolated transport checks, with real client-network and managed authorization tests still required.

## Managed node pilot

Setup now registers relay, exit and combined nodes through a common registration API. An invitation enrolls a native Linux agent, which keeps its credentials and applied policy on disk. The agent reconciles authenticated WireGuard peer links for adjacent nodes and binds transit listeners to private addresses. New NaiveProxy routes are published only after the public HTTPS and UoT checks succeed. A dedicated exit now starts its own Caddy, authorization, UoT, issuer, gateway and certificate renewal processes from the same native agent installation. The public hostname is pinned in the node registration. A direct route can only be attached once the node acknowledges a policy and its public HTTPS ingress is verified.

The Linux fixture `tests/managed_nodes.py` exercises registration, automatic links, two relays, both probes, failed publication during a middle relay outage, recovery and stable subscription URLs. The fixture also exercises the exact Setup installation command with systemd, repeated installation, generated exit identities and exit restart. The shared-host installer now discovers an existing Docker Traefik file provider, publishes a node-specific HTTP router and TLS passthrough route, and binds Caddy to private bridge ports. A field test confirmed real ACME certificate issuance, direct HTTPS and UoT traffic, repeated installation, exit restart and subscription URL stability against an existing Traefik instance. Existing node migration and public-network acceptance for the remaining protocols remain part of the delivery sequence below.

## Common controller model

The Go `stackstate` package now parses the existing route and account files, validates the catalog, calculates topology revisions and route names, and prepares route and account changes. `profiles` renders the same NaiveProxy links for the panel, subscription feed, CLI and private client exports. `oremctl` is the native command shipped with the panel image. The Go CLI owns deployment orchestration and the publication lock. The shell entrypoint locates or builds the CLI. Existing IDs, login names, credentials, subscription tokens and on-disk files are preserved.

The account model also derives independent credentials for VLESS, Trojan and Hysteria 2 from the account secret, stable login, route ID and protocol. A password change rotates these derived credentials, while renaming an account or route preserves the identity. NaiveProxy uses its existing credentials. Engine reconciliation and verified publication of the new protocols remain the next delivery work.

## Managed multi-protocol routes

Setup can prepare a new four-protocol route through native managed relays to a native managed exit. The controller reserves two additional ports on each relay (REALITY TCP and Hysteria 2 UDP share a port number, while Trojan has a separate TCP port). Relay agents forward opaque traffic between authenticated WireGuard peers. At the exit, one Xray process per route handles REALITY and Trojan, and one official Hysteria process handles QUIC. The existing Naive gateway retains its route identity and UoT. Each engine has a separate private listener and receives only the route's allowed credentials. REALITY uses a private HTTPS decoy that rejects CONNECT, so its fallback cannot reach the direct Naive gateway. Hysteria authentication and traffic control bind loopback.

The controller publishes the route catalog and all four profiles only after successful HTTPS and UDP probes for each public ingress. The profiles share the route ID and existing subscription URL. Xray updates users through its private API and Hysteria updates its HTTP credential table and disconnects revoked sessions. Removing a route retires its engine and listener reservations. Setup supports creating, reconfiguring and removing multi-protocol routes. Reconfiguration reserves spare listeners under a new generation, stages the existing route grants, and verifies all four public profiles before publishing the replacement. The logical route ID, derived credentials, grants and subscription URL remain stable. The controller retires old listeners and enrollment identities after publication and retries interrupted retirement. Direct routes on native managed exits can enable all four protocols using the same signed policies and verification gates. The master adoption flow binds the existing direct ID and local relay IDs to a registered native exit. It prepares the existing grants and reserves direct protocol listeners, verifies every existing public entry and a live subscription, then publishes the catalog binding. For a legacy installation the Go installer imports the issuer, gateway identity, enrollment store, rotation state and Caddy certificate storage. The existing authenticated HTTPS frontend remains reachable through the native ingress. On shared Traefik, the migration router publishes only after native TLS and policy readiness. Rollback removes the owned router and stops the imported agent so the previous deployment can reclaim the ports. The legacy public gateway port must be released before starting the imported agent; keep a copy of the pre-adoption catalog and existing web frontend configuration.

Field tests on distinct VPS hosts verified native Direct behind existing Traefik with real ACME TLS, route replacement on spare ports, and single-route revocation for all four profiles. The subsequent fleet migration covered two managed exits and three managed relays, with eleven existing routes and up to three relay hops. All 44 published profiles passed HTTPS and UDP from external VPS hosts. Revocation of the two three-relay routes disabled eight previously issued profiles while the control account and both Direct routes remained usable. Route IDs, account grants and subscription URLs were preserved.

Public listener addresses may be provider NAT mappings. The native relay binds its public forwarding sockets on the host while binding transit sockets to the assigned WireGuard address. A field test found that WireGuard packets on one link failed to arrive at the destination on UDP 29546. An isolated bidirectional probe confirmed UDP 8443 worked, and the same enrolled nodes applied the new port through signed policy without changing their identities. An operator can select the private link port during registration. Client-network compatibility and certificate renewal across the heterogeneous fleet remain separate acceptance gates.

## Health and traffic

Health checks use a separate controller-owned identity per route, independent of user grants. Published managed exit policies receive those credentials, while legacy local probes remain temporary. The controller checks HTTPS and UDP through each public profile and measures Naive HTTPS round-trip time from the controller. Setup caches results by topology revision and refreshes the canvas periodically.

Managed exits account for traffic once at the authenticated exit. Xray and Hysteria use their native cumulative statistics. The Caddy accounting module wraps authenticated Naive CONNECT streams and writes periodic cumulative byte counts, including protocol padding. Node and controller ledgers persist high-water marks and counter epochs, so replayed reports do not inflate totals. A sudden process or host failure can lose traffic since the last sample. The Users page displays recorded managed traffic. Probe identities are filtered from controller user totals. The fleet acceptance check verified that the two exits contributed independent counters and that their sum matched the displayed user total.

## Delivery sequence

1. Stabilize and inventory existing deployments. Record ports, ingress owners, public DNS/TLS, existing credentials and route IDs privately. Fix the current subscription refresh path with a real client test.
2. Share agent reconciliation and TCP transport code while retaining the existing enrollment, signature verification, CA renewal and route lifecycle. Prove the existing NaiveProxy behavior and offline restoration. Build the UDP transport pilot on spare ports.
3. Implement a single node registration and installation command. The installer checks host capabilities, enrolls with a short-lived single-use invitation and pins the controller identity. It persistently owns only its managed resources. Verify repeated installation, upgrade and removal. Migrate legacy agents without changing live endpoints.
4. Extend the Go route and account registry to own protocol profiles and credentials. Move CLI business logic from shell in increments, using one Go implementation for CLI and panel and preserving existing storage compatibility or providing a tested migration. Bind an exit engine to a route-specific private ingress and policy. Prove live creation, password rotation and revocation without interrupting unrelated sessions.
5. Integrate the four protocols with the Setup graph, preview/apply operations and subscription exporters. Keep one stable route ID and existing subscription URL. Publish only verified profiles. Support protocol selection and client-specific feed compatibility.
6. Add health and latency checks from explicitly identified vantage points, including a dedicated probe identity and authenticated HTTPS and UDP transfers. Collect traffic once at the exit with durable counter epochs and idempotent reporting. Expose activity and freshness separately from enabled status.
7. Roll out one node at a time after the pilot. Verify production routes after each transition. Retire obsolete components only after their replacements are proven. Test encrypted controller backup and restore, policy-key rotation and certificate renewal.

## Service and deployment scope

A complete installation has an authenticated web panel, a Go CLI, one agent per traffic host, multi-protocol routes and subscription feeds, public certificate renewal, route latency and health measurements, and per-user traffic accounting. Display recent activity separately from an account's administrative enabled state. Implement metrics after route and authorization correctness, with one accounting point at the exit and durable reporting across reconnects. A successful process or TLS check alone does not establish a working proxy route.

The intended installation UX is Setup → Add node → Copy install command, followed by one invocation on the VPS (`orem join <enrollment-token>` is the intended CLI). The command enrolls the agent, discovers existing ingress and available sockets, checks the host and persists registration. Subsequent route changes and updates come from Setup or the Go CLI. Dedicated controllers and exits can use Caddy without bundled Traefik. Existing shared hosts retain their ingress owner. A dedicated relay requires no HTTP gateway unless its selected public ingress needs one. Uninstall must remove only OREM-owned resources.

The initial estimate for the wider implementation was 30–50 engineering hours, with the largest uncertainty in authenticated UDP transport, live engine reconciliation and real-network compatibility. Re-estimate after the first transport and engine gates. The estimate excludes subsequent large-scale operational testing and unexpected upstream regressions.

## Acceptance gates

The pilot is a client through two managed relays to an exit. Verify all four public profiles with HTTPS and a real UDP transfer and confirm the expected exit. Revoke the pilot route for one test user, then check all four old profiles fail for new connections while a second user and a neighboring route still work. Existing-connection revocation behavior must be measured and documented per engine. Repeat after relay, exit and controller restarts, including starting a node while the controller is unavailable. Test invalid signatures, older revisions, interrupted apply, port conflicts, a missing intermediate relay and repeated installation. The route and subscription IDs persist across changes. Check refresh on actual HAPP and NaiveProxy-capable clients. Review public port selection from the intended client networks before retiring legacy routes.

## References

- [Docker Swarm manager failure behavior](https://docs.docker.com/engine/swarm/admin_guide/)
- [Xray API](https://xtls.github.io/en/config/api.html)
- [Hysteria 2 protocol](https://v2.hysteria.network/docs/developers/Protocol/)
- [Hysteria traffic statistics and client disconnect](https://v2.hysteria.network/docs/advanced/Traffic-Stats-API/)
- [Caddy HTTP and Layer 4 modules](https://caddyserver.com/docs/modules/layer4.handlers.proxy)
- [Traefik TCP and UDP routing](https://doc.traefik.io/traefik/v3.4/routing/routers/)
- [WireGuard](https://www.wireguard.com/)
- [Marzneshin](https://github.com/marzneshin/marzneshin) and [Marznode](https://github.com/marzneshin/marznode) for controller/backend separation.
- Historical OREM multi-protocol prototypes and test fixtures: `616e6c9`, `f6f5ab1`, and the subsequent migration `3c96cf5`. Reuse lessons and relevant tests after validating their assumptions against the current code.
