# Development

## Documentation and review

`README.md` owns the introduction and guide navigation; `running.md` owns
controller operation; `architecture.md` owns component boundaries and state
lifetimes. Specialist guides own their deployment or client procedures. This
document owns contributor rules and verification. Keep a fact in its owning
guide and link to it instead of maintaining parallel instructions.

Rules below distinguish **Enforced** (a named automatic check), **Invariant**
(a behavior contract verified by review and relevant tests), and **Practice**
(a maintainability preference). Do not describe a practice as a build guarantee.

**Enforced — `TestGoFormatting`:** Go files under `apps/` and `caddy/`
must match gofmt, including tests and build-tagged files. Vendor and hidden
directories are excluded. Windows checkout line endings are accepted.

**Enforced — `TestPackageEntryFiles`:** every Go package with multiple
production files has a `<package>.go` entry file. Commands use `main.go`.
Put the primary type or operation there and keep related details in named
sibling files. The check verifies the filename. Reviewers check the content.

**Enforced — `TestFoundationImports`:** `stackstate`, `nodepolicy` and
`transport` use no other application packages. `profiles` may import
`stackstate`. Controller packages must stay independent of the panel.
Relay and exit implementations must stay independent of the node agent.
The check reads direct imports in production Go files under `apps/internal`
across build tags.

**Enforced — `TestDocumentedChecks`:** the six Go/Node commands listed by the
test must appear as complete lines in both this guide and `check.yml`. This
catches removal or drift of those commands; it is not a YAML execution proof
or a catalog of every integration job. All three checks run through
`go test ./...` in `apps`; `TestCheckersRejectViolations` checks their small
formatting, import and command predicates against negative examples.

**Invariant:** an operation that replaces state must preserve the documented
commit and rollback behavior on failure. Resource and goroutine owners must
make cancellation and cleanup explicit. Verify affected failure paths with
tests; use race tests when changing shared state or concurrent lifetimes.
Static checks do not prove these contracts or public-network availability.

**Practice:** use the repository Go skills for linear flow, explicit ownership
and package naming. Prefer a cohesive operation over extra layers. Do not add
blanket lint exceptions, line-count limits or a new package just for symmetry.

## Components

| Role | Configuration and assets |
| --- | --- |
| Master | `ctl`, root `compose.yaml`, the shared `Dockerfile`, and the enrollment and master policy overlays in `deploy/exit/`. Bundled ingress reads `traefik/dynamic/`. |
| Managed exit | `apps/cmd/node`, `apps/internal/exitnode`, `apps/internal/nodeinstall` and `apps/internal/exitnode/hysteria`. The legacy Compose deployment remains in `deploy/exit/managed/`. |
| Relay | `apps/internal/relay` runs managed listeners through `apps/cmd/node`. `deploy/relay/` contains the standalone TCP relay Compose file and HAProxy configuration. See [relay deployment](relays.md). |

`ctl` loads the base Compose file, then the enrollment overlay when enabled,
then the local `compose.override.yaml` when present. Put host-specific
overrides in that last file. The Go deployment package (`apps/internal/deployment/`) enforces this order.

The production panel HTML owns the markup for the interactive UI kit preview.
Run `python3 docs/uikit/sync-panel-preview.py` after changing the page or its
404 template. CI checks the generated preview for drift.
The [UI kit catalog](uikit/index.html) groups components, patterns and real
panel previews. Panel and kit share interaction styles, graph styles and the
grouped dropdown implementation. Keep the remaining equivalent panel and kit
tokens and component rules aligned. Verify both themes and narrow layouts.
Panel and kit share `web/styles/fonts.css`: system fonts for interface text
and monospace for addresses and commands, with Noto Color Emoji for emoji.
Only the emoji font loads from Google Fonts, with system emoji fallback when
the service is unavailable. The panel CSP permits its stylesheet and font
origins without allowing external scripts or API connections.

See [the package map](architecture.md#package-map) for ownership and entry
points. Use `stackstate.ValidExitHost` when accepting new exit hosts.
The catalog reader also accepts historical host records.

Browser features live in `apps/internal/panel/web/scripts/`. Keep deferred
scripts in dependency order in `index.html`. Register assets in `panel.go`
and regenerate the kit with `python3 docs/uikit/sync-panel-preview.py`.
`TestEmbeddedWebRoutes` checks resources linked from the production HTML.

`oremctl` owns setup and commands; it parses `.env` as data and never
sources it. Keep new settings in its allowlist and document them in `running.md`. The shell entrypoint only locates or builds the binary. The separate `caddy/` Go module registers accounting and certificate extensions for the custom Caddy build.
The renewal scheduler calls `apps/internal/alerts/` for SMTP and Telegram
delivery. The managed node agent and standalone workers share the policy
polling loop in `apps/internal/nodepolicy/`.
The relay uses `apps/internal/transport/` for opaque TCP forwarding. `apps/internal/gateway/` owns the gateway CA, signer, issuer, renewal and certificate observations. The
node executable (`apps/cmd/node`) selects relay operations or exit policy
commands (`exit` subcommand). Both existing Docker targets use this binary.
The four source entrypoints are `authorizer`, `ctl`, `node` and `panel`.
The controller binary is installed as `oremctl` to coexist with the shell launcher.
The node image retains its executable path for installed agents and older installers.

The [distributed node plan](internal/distributed-node-plan.md) records the
original design and acceptance gates. Consult the operating guides for current procedures.

## Public examples

This repository is public. Use reserved example domains (`example.com`) and
documentation IP addresses (`192.0.2.0/24`) in guides and sample configurations.
Do not include real deployment domains, server IP addresses, SSH key names,
workstation paths or deployment records. Keep those in private operator notes
outside this repository.

## Checks

```sh
for script in ctl tests/run.sh scripts/update-controller.sh tests/update-controller.sh; do sh -n "$script"; done
sh tests/run.sh
sh tests/update-controller.sh
node tests/relay_installer.cjs
node tests/topology-routing.cjs
node tests/route-names.cjs
node tests/subscription-appearance.cjs
python3 tests/panel_browser.py
cd apps
go test ./...
go vet ./...
cd ..
```

The browser test runs the UI kit panel preview with sample data in headless Chrome.
Set `CHROME_BIN` if Chrome or Chromium is outside PATH. CI also checks the
node image against `registration.ExitAssets()` using `OREM_TEST_NODE_IMAGE`.

The shell tests use isolated temporary directories and a Docker command stub.
They check credential persistence, legacy migration, per-user exports, list/link
commands, revocation, registry publication rollback, input rejection, command
selection and mode-switch handling.

The controller updater fixture checks all three image replacements, incomplete
releases, download and activation failures, configuration validation, rollback
and preservation of registrations, routes, exports, signing keys and certificates.
It also checks that rollback retains writes made after the backup.
These fixtures do not establish that Docker, ACME, Traefik or an authenticated
public tunnel works.

On a Docker host:

```sh
NAIVE_DOMAIN=notes.example.com ACME_EMAIL=you@example.com sh ctl generate
sh ctl validate
```

Validation builds the pinned plugin and authorizer images and validates the real Caddy config.
It creates the configured network if needed in bundled mode but starts no service
listeners. CI runs the shell and Go tests, renders both Compose profiles, builds
the images, validates Caddy and checks private bind mounts. The live-account
regression uses built Caddy and sing-box binaries, a loopback TCP passthrough
relay, and a disposable registry:

```sh
python3 -m pip install h2==4.4.1
go -C apps build -o /tmp/naive-authorizer ./cmd/authorizer
go -C apps build -o /tmp/naive-panel ./cmd/panel
python3 tests/live_accounts.py /path/to/caddy /path/to/sing-box \
  --authorizer /tmp/naive-authorizer --panel /tmp/naive-panel
```
CI caches Docker builds with BuildKit. The WireGuard job consumes the exact
node image exported by the stack job and exercises native installation, local
upgrade, deliberately failed activation, rollback and identity preservation.
Successful main-branch runs publish the tested node, panel, Caddy and authorizer
images to GHCR by default under the full commit SHA. See the [registry settings](exit-nodes.md#use-a-different-container-registry). The publish summary records image digests.

Public certificate issuance and ISP connectivity
require the separate deployment/client checks in the operating guides.

Add `--route-policy-proof` to run the live route authorization tests.
The fixture binds separate exit listeners to loopback and sets a fixed
`X-Naive-Ingress` value on each listener's private authorization request.
It updates an account through `ctl` and the panel API, then checks the
subscription feed, exports, existing HTTP/2 sessions, and fresh connections.
The same atomic user registry update controls all of them. The loopback
fixture models ingress isolation.

To exercise the authenticated transport as well, build the relay and append
`--route-relay /tmp/naive-route-relay` to the route authorization test command. The fixture
requires OpenSSL to issue disposable server and client certificates.

```sh
go -C apps build -o /tmp/naive-route-relay ./cmd/node
```

The two chained paths then carry the original client TLS session inside
mutual TLS. The fixture checks that the receiver rejects a connection with
no certificate and one with a valid certificate assigned to another route.

Run the shared-gateway enrollment test with the same Caddy, sing-box,
authorizer, panel, and relay binaries:

```sh
python3 tests/relay_enrollment.py --caddy /path/to/caddy --sing-box /path/to/sing-box \
  --authorizer /tmp/naive-authorizer --panel /tmp/naive-panel \
  --relay /tmp/naive-route-relay --openssl "$(command -v openssl)"
```

The fixture enrolls a second entry and renews the first entry's certificate
while HTTPS and UoT streams remain open. It checks pending route denial,
publication through the panel, token replay, and a key presented for a
different route during connection and renewal. It also checks gateway
certificate reload, overlapping CA bundles, and new handshakes after the
old CA is removed while the original streams remain open.

Run the isolated Hysteria transport test on a Linux host with root access,
WireGuard, iproute2, OpenSSL and curl. Supply the official Hysteria 2 binary
and the built node executable. The fixture creates and removes its own
network namespaces, with no public listeners.

```sh
go -C apps build -o /tmp/orem-node ./cmd/node
sudo python3 tests/wireguard_transport.py --node /tmp/orem-node --hysteria /path/to/hysteria
```

Keep the forwardproxy reference pinned to a reviewed commit on its `naive`
branch. A stock Caddy image or the original forwardproxy module is not a substitute
for the padding-enabled fork. After dependency changes, repeat image build and
Caddy validation before deployment. Image tags are version pinned, not digest
pinned; base-image bytes can change when publishers rebuild tags.
