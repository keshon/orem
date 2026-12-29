# Running and recovery

The controller's route and account operations run through the native Go `oremctl` command. The panel image includes it. For a checkout on the host, the `ctl` launcher builds and caches the command from the current source with Go if available, or uses Docker to build the `ctl` image. Existing `.state/users`, `.state/routes.conf`, client exports and subscription URLs are retained.

## Requirements

- Linux VPS, POSIX shell and standard utilities (`od`, `tr`, `sed`, `grep`,
  `mktemp`, `flock`). `curl` is needed for the public website check.
- Docker Engine and Compose v2.24 or newer supporting `up --wait --wait-timeout`.
  Follow the [Docker Engine installation guide](https://docs.docker.com/engine/install/).
  The helper does not install Docker or alter your firewall.
- A public DNS hostname you control, resolving directly to the VPS. Use a DNS-only
  record, without an HTTP CDN proxy. If you publish AAAA, IPv6 must also reach it.
- Public inbound TCP 80 and 443. Outbound DNS, HTTPS and destination traffic must
  work. Builds need access to Docker registries and Go module sources.
- In bundled mode, no other process may own TCP 80 or 443. If Traefik already
  runs on the server, use external mode instead.

Run commands from this project directory. Deployment commands require Docker
access. Account commands use the registry and exports directly. Bundled Traefik
uses the file provider. If you previously used its Docker provider for extra
services, migrate those routes to files in `traefik/dynamic/` before upgrading.

## Initial setup

```sh
sh ctl setup
```

For unattended setup, set the two required values before the first run:

```sh
NAIVE_DOMAIN=notes.example.com ACME_EMAIL=you@example.com sh ctl setup
```

Or copy `.env.example` to `.env`, edit it, then run `sh ctl up`.
An existing `.env` takes precedence over inherited settings. Values are literal
unquoted strings: do not use shell expressions, inline comments or `export`.
Unknown setting names are rejected. Credentials are generated independently of
`.env` and kept under `.state/`.

Setup builds and validates before starting containers. A failed setup leaves its
configuration and credentials in place for correction and retry. If startup
partially succeeds, inspect `sh ctl logs`, correct the issue and rerun `up`,
or use `down` to stop this project's containers.

## Settings

| Setting | Purpose |
| --- | --- |
| `RELAY_ADDRESS` | Fallback entry VPS IPv4 address for the original Two-hop profile |
| `NAIVE_DOMAIN` | Required lowercase public hostname; also used for the site and client connection |
| `ACME_EMAIL` | Required certificate contact email |
| `TRAEFIK_MODE` | `bundled` starts the included Traefik; `external` starts the exit services without Traefik |
| `PROXY_NETWORK` | Shared external Docker network, default `proxy` |
| `HTTP_ENTRYPOINT` | Traefik HTTP entrypoint name, default `http` |
| `HTTPS_ENTRYPOINT` | Traefik TLS entrypoint name, default `https` |
| `TRAEFIK_IMAGE` | Bundled Traefik image; version default lives in Compose and the helper |
| `ROUTE_ACCESS` | Enables editing per-user route restrictions after [authenticated ingress](relays.md#authenticated-transport) is ready; defaults to `off` |
| `TZ` | Container timezone, default `Europe/Moscow` in the helper |
| `STACK_PANEL` | Enable the optional panel, default `off`. |
| `STACK_ENROLLMENT` | Enable enrollment, requires the panel. |
| `OREM_NODE_IMAGE` | Trusted upgrade image repository, without a tag or digest. Defaults to `ghcr.io/keshon/orem-node`. |
| `OREM_PANEL_IMAGE` | Panel image repository used by the controller update script. Defaults to `ghcr.io/keshon/orem-panel`. |
| `OREM_CADDY_IMAGE` | Controller Caddy image repository. Defaults to `ghcr.io/keshon/orem-caddy`. |
| `OREM_AUTH_IMAGE` | Controller authorizer image repository. Defaults to `ghcr.io/keshon/orem-auth`. |
| `OREM_REGISTRY_USERNAME`, `OREM_REGISTRY_PASSWORD` | Optional controller credentials for reading a private registry. |
| `OREM_REGISTRY_TOKEN_HOST` | Explicit trusted Bearer token endpoint host when different from the registry. |

Bundled mode requires the default entrypoint names. Image and plugin build pins
live in `Dockerfile`. This stack supports one hostname and multiple named users.

## Existing Traefik

Use these settings with your usual `traefik-compose-generator` deployment:

```dotenv
TRAEFIK_MODE=external
PROXY_NETWORK=proxy
HTTP_ENTRYPOINT=http
HTTPS_ENTRYPOINT=https
```

The existing Traefik must have Docker discovery enabled, be attached to that
network, accept HTTP on public 80 and TLS on public 443, and discover this
project's labeled Caddy container. Account for any provider label constraints.
No Caddy ports are published directly to the host. Existing Traefik owns its
own certificates; Caddy owns the certificate for the NaiveProxy hostname.

Do not create another router with the same hostname. Avoid global HTTP redirects
that take priority over the ACME HTTP-01 challenge route, and avoid a catch-all
TCP router that captures this hostname. The reference's `XRAY_MODE=true` puts
Traefik behind Xray on a private port; that topology is not supported by this
stack's external-mode recipe. Use a Traefik instance directly reachable on
public 443 for the passthrough route.

When switching modes, run `sh ctl down` first, edit `.env`, arrange the
external Traefik if needed, and run `up`. The helper refuses to switch a recorded
running deployment's mode without stopping it first. `down` targets only the
OREM Compose project (the deployment ID is `naive-proxy-stack`), never an independently deployed Traefik.

## Commands

| Command | Effect |
| --- | --- |
| `sh ctl` | Show command help |
| `sh ctl setup` | Configure a fresh deployment, build, validate and start |
| `sh ctl generate` | Configure and generate private client files without Docker |
| `sh ctl validate` | Generate client files, ensure network, build image and validate Caddy without starting services |
| `sh ctl up` | Build, validate and start configured services |
| `sh ctl status` | Show this project's containers |
| `sh ctl logs` | Show the last 100 lines of container logs |
| `sh ctl client` | Regenerate all users' client files using saved credentials |
| `sh ctl user add NAME` | Create credentials and client files for one user |
| `sh ctl user rename NAME NEW_NAME` | Rename an account and keep its credentials |
| `sh ctl user disable NAME` | Suspend proxy access and remove the account's exports |
| `sh ctl user enable NAME` | Restore proxy access and exports using the same credentials |
| `sh ctl user details` | List account status and known creation dates without credentials |
| `sh ctl user remove NAME` | Revoke a user and remove their generated client files |
| `sh ctl user password-rotate NAME` | Replace a user's credentials and regenerate profiles |
| `sh ctl user subscription NAME` | Create or show the private subscription URL |
| `sh ctl user subscription-rotate NAME` | Replace the subscription URL |
| `sh ctl user subscription-revoke NAME` | Revoke the subscription URL |
| `sh ctl user link NAME [ROUTE]` | Print allowed private links, optionally for one route |
| `sh ctl user routes NAME [--all\|ROUTE...]` | Show or update the user's allowed routes |
| `sh ctl user list` / `sh ctl users` | List names without passwords |
| `sh ctl check` | Request the public website with normal certificate verification |
| `sh ctl down` | Remove this project's containers; keep external network and persistent files |

Do not use shell tracing (`sh -x`) when handling credentials. The helper does not
print client contents, but the exported files contain the proxy password. Its
`.state/lock` directory prevents overlapping credential generation and deployment.
If a process was killed, verify it has stopped before removing that empty lock
directory with `rmdir .state/lock`.

## Users

Fresh installations create a `default` account. Existing installations migrate
the old `.state/credentials` file to `.state/users` on the first generation or
user command, keeping the login and password as `default`. The obsolete file is
removed after the registry is validated. Existing imported profiles keep working.

```sh
sh ctl user add mom
sh ctl user add dad
sh ctl user list
# The shorter alias:
sh ctl users
sh ctl user link mom
sh ctl user remove dad
```

Names are local labels of 1-32 lowercase letters, digits, underscores or hyphens,
starting with a letter. Each receives an independent random login and password.
The same person's profile can be used on several devices. Duplicate names,
unknown users and removal of the last remaining user are rejected.

Direct access gives the user `clients/NAME/naive.json` and
`clients/NAME/share-link.txt`. Access to the original Two-hop route adds
`clients/NAME/share-link-2hop.txt`. Other allowed relay routes get
`clients/NAME/share-link-route-ROUTE.txt`. This command
uses saved credentials and requires no proxy restart. See the
[two-hop client setup](clients.md#optional-two-hop-profile).
The top-level `clients/naive.json` and `clients/share-link.txt` are aliases while
`default` is enabled and has Direct access. Removing `default` removes those exports.
Listing users shows names only; `user link NAME` deliberately prints a secret.

After the live authorizer is running, adding, revoking, enabling or disabling
a user applies to new tunnels without reloading Caddy. Existing HTTPS and UDP
over TCP tunnels, including those of a disabled user, can drain. The decoy site
keeps serving requests. This applies to both the direct and relay profiles.

After an upgrade that recreates ingress or Caddy, give TLS routing time to settle.
Retry the normal certificate-verified site check at short intervals for up to
one minute. If TLS still fails, inspect the Traefik and Caddy logs. Once the decoy site
responds, verify the authenticated panel, then test HTTPS and UDP-over-TCP on
each configured proxy profile. A disposable account can verify live disable
while an existing session carries traffic. See [client verification](clients.md#verification).

On an existing deployment, copy any custom files from the former root
`site/` to `deploy/exit/site/` if you serve static content. If you have a
host-specific Caddyfile, merge the new CONNECT route from
[the default Caddyfile](../deploy/exit/caddy/Caddyfile). Remove the old
`auth.caddy` import and keep the website and panel routes. Use `sh ctl up`
once to start the authorizer and apply the routing change. That one-time
change can interrupt tunnels. The old generated `.state/auth.caddy` file can
be deleted after verifying the upgrade. On a fresh checkout, user changes
made before startup take effect on the first `up`.

## Named routes

Use **Setup** in the panel to add, extend or reconfigure a route. Review the
hop order and relay settings before saving. For a manually configured stack,
create an untracked `routes.conf` in the exit checkout. Each line contains
a lowercase route ID followed by one to eight IPv4 relay endpoints in connection
order. A missing port defaults to 443. Blank lines and lines beginning with
`#` are ignored.

```text
entry-b 192.0.2.20
via-c 192.0.2.30:443 192.0.2.20:443
```

The example has two entries. `entry-b` forwards to the exit. `via-c` forwards
to `entry-b`, which then forwards to the exit. Configure each relay's
`NAIVE_UPSTREAM` separately. The exit reads this file to generate profiles
and display Setup. Changing the file does not configure remote relays.

Run `sh ctl topology` to validate and inspect the paths, then run
`sh ctl client` to refresh on-disk exports. The direct profile, legacy
`RELAY_ADDRESS` profile, and existing subscription URLs stay usable.
Subscription refresh picks up current routes. To copy an individual named
route from SSH, run `sh ctl user link NAME ROUTE`.

Each entry endpoint selects one route. A relay endpoint shared across routes
must have one next hop. The parser rejects loops and reserves `direct` and `routes`. The ID `relay` belongs to the original
Two-hop profile. On the first write through the panel or `ctl route`, the current settings are
saved to `.state/routes.conf`. Once it exists, that file takes precedence.
Back up both route files if present, alongside `.env`. Keep the managed copy
private and writable by the panel's operator account.

Use `sh ctl route create ID HOP...` or `sh ctl route edit ID HOP...`
over SSH. Route paths are named automatically from node codes, display names
and addresses. There is no separate route name or Rename action. Setup assigns
an opaque ID to a new route; existing IDs and subscription URLs stay stable
when its path or node names change. Direct uses the shared exit.
Editing the original Two-hop route writes the managed `relay` entry. It takes
precedence over `RELAY_ADDRESS`, which remains the fallback before that first
edit. Saving its existing path and default name preserves its share link.
If the entry endpoint changes, refresh the subscription or reimport the
profile. Previously imported standalone links still point at the old endpoint.

## Certificates and public content

Caddy requests and renews its own certificate using HTTP-01 through Traefik's
HTTP router. TLS-ALPN challenges are disabled so they do not depend on Traefik's
handling of the ACME ALPN. TCP 80 must remain reachable for renewals. Certificate
storage is `data/caddy/`; do not delete it during routine updates. Caddy's
automatic HTTPS redirect handles normal HTTP requests.

The `deploy/exit/site/` directory is the public document root. Only put publishable files in
it. The starter page is a small placeholder; replace it with your own content.
Static content changes do not require an image rebuild.

## Verification and troubleshooting

Run `sh ctl check` after certificate issuance. A trusted public HTTPS
response checks DNS, reachability, the TLS route and the website, but does not
check authentication, proxy forwarding or your Russian ISP's filtering.
Complete the [authenticated client test](clients.md#verification) separately.

- **Port already allocated:** inspect the existing listener or Docker port
  mappings. If it is your Traefik, use external mode rather than stopping it.
- **Certificate issuance fails:** inspect Caddy logs; check A/AAAA records,
  public TCP 80, CAA records and competing HTTP routers. Fix the cause and retry.
  Avoid repeatedly deleting certificate data or restarting into issuance limits.
- **Website works, tunnel fails:** verify the client actually supports NaiveProxy,
  imports the right credentials and uses HTTPS/HTTP2. Check another network to
  distinguish server configuration from ISP filtering.
- **External mode gives 404 or the wrong certificate:** verify the Docker network,
  provider constraints, entrypoint names and conflicting routers. TLS must pass
  through to Caddy for this hostname.
- **Validation fails after an interrupted first run:** restore matching secrets
  if available. The helper refuses malformed credentials rather than replacing
  them silently.

## Recommended directory layout

On a new master, keep the controller checkout under `/opt/orem/controller/`.
The native installer creates `/opt/orem/nodes/<id>/` on each managed host.
For a master that also acts as an exit, both directories exist on the same host.

```text
/opt/orem/
├── controller/       # Compose, panel, .env, .state, data and clients
└── nodes/
    └── master/        # Registration, native release, policy and exit state
```

Keep other websites in their own application directories. On dedicated relay
and exit hosts, only the native node directory is required. The controller
checkout path is operator-selected; existing deployments can keep their path.
An adopted master uses the gateway name and public address saved in its
registration. C never reads the old checkout to initialize gateway state.
Leave the original registration and import marker intact for rollback to B.
Keep the native exit's `state/exit/pki` and `state/exit/peers` in the backup.

Both `ctl up` and `ctl validate` select build targets from the active Compose
services. When the native agent owns authorization and enrollment, keep the
override that excludes those services. The standalone Compose installation
still uses them. If relocating the controller, recreate
only the existing Compose services with their original project name so bind
mounts follow the new checkout. Run the existing node installer against the
retained registration to refresh the saved Traefik ingress location. Back up
state first and verify the site, panel, routes and subscriptions afterwards.

## Updates, backups and recovery

For enrolled native nodes, use [local or centralized upgrades](exit-nodes.md#update-enrolled-nodes).
Use images from the configured registry (GHCR by default) and the full commit
SHA from a successful CI publish job.
For the controller, retain the existing checkout, Compose project, overlays
and service selection. Back up the state before updating software.

### Update the controller

On the existing controller host, if the checkout predates
`scripts/update-controller.sh`, obtain that script from a published release.
Run from the controller checkout (a detached release checkout is supported):

```sh
cd /opt/orem/controller
sh scripts/update-controller.sh
```

Without arguments, the script checks upstream commits from newest to oldest
for published images of the active controller services at the same SHA, skipping incomplete releases.
The release workflow publishes the panel tag after the other tested images.
If the registry cannot be queried, the update stops before replacing the
running services. To select a specific published release, pass its full SHA:

```sh
sh scripts/update-controller.sh <full-release-commit-sha>
```

If an older updater stops with `The existing auth service must be running`,
check the active Compose model with the same files and profiles used by the
updater. If the native exit owns authorization and Compose excludes `auth`,
run the published updater once from a temporary file beside the old script.
Set `version` to the full published commit SHA. Keep the tracked checkout clean.

```sh
(
    set -eu
    : "${version:?Set version to the published SHA}"
    git fetch origin main
    git merge-base --is-ancestor "$version" origin/main
    updater=$(mktemp scripts/update-controller.XXXXXXXX)
    trap 'rm -f "$updater"' EXIT
    git show "$version:scripts/update-controller.sh" > "$updater"
    sh "$updater" "$version"
)
```

If Compose includes `auth`, diagnose the stopped service before updating.

The script requires a clean tracked checkout, Docker Compose, curl, Git and
Linux flock. It follows the configured Git upstream when on a branch, or
`origin/main` when checked out at a release SHA (detached HEAD).
It fetches the requested release and permits fast-forward updates only.
If the script was copied into an older checkout manually, it preserves that
copy in the recovery directory before installing the tracked release version.
By default it pulls `ghcr.io/keshon/orem-panel:<sha>`,
`ghcr.io/keshon/orem-caddy:<sha>` and `ghcr.io/keshon/orem-auth:<sha>`.
Set `OREM_PANEL_IMAGE`, `OREM_CADDY_IMAGE` and `OREM_AUTH_IMAGE` in the
deployment's `.env` or shell environment to select other repositories
(without tags or digests). Authenticate with `docker login` for private registries.

The updater reads the active Compose services with `config --services`.
It updates `panel` and `naive`, plus `auth` when enabled. When the native exit
owns authorization, its agent update supplies the authorizer. Keep the Compose
override in place. A stopped but enabled service blocks the update.
These services must use their standard `naive-proxy-*:local` tags.
The script downloads the selected images before
stopping services and retains the previous image IDs, source revision and
resolved Compose configuration. The existing Compose project name stays fixed.
It follows the enrollment overlay and local `compose.override.yaml`, in that
order; an explicit shell `COMPOSE_FILE` takes precedence for custom deployments.
It archives `.env`, `.state`, clients, local policy signing data, Caddy data
(including certificates) and Caddy configuration data when present. Custom
bind mounts outside these paths need their own backups.

After validating the new Compose and Caddy configurations, it recreates only
the selected services with their existing mounts. Caddy and any enabled auth service must pass
Docker health checks; the panel must answer the local session, account and
Setup probes. A failed validation, activation or readiness check stops the
candidate services using the saved Compose configuration, restores the selected
prior images and the prior Git revision,
and checks the restored controller. Catchable termination signals also trigger
rollback; power loss or SIGKILL requires operator recovery from the retained
files. Caddy restarts briefly interrupt its website and proxy connections.
Traefik and native node services are not recreated.
The live state stays in its existing directories throughout; rollback does
not overwrite it with an older snapshot, which could revert committed changes
or policy versions. The private
recovery archive under `$HOME/orem-controller-backup.*` includes credentials
and signing material; restrict access and retain it until verification is
complete. It is an unencrypted local recovery copy. Use the encrypted backup
procedure below for off-host storage and disaster recovery.

Avoid edits to controller configuration and concurrent CLI operations during
the update. Native agents continue serving their last committed policies.
The local checks verify the controller API and its ability to read state;
use Setup to verify route connectivity after the update.

### Backups and recovery

With the controller panel stopped, use the encrypted backup command from the
stack checkout. Native traffic agents continue serving their last committed
policy. Read a passphrase of at least 12 characters from standard input. The
archive contains the deployment source, including the Caddy module and update
scripts, private controller state and standard
signing identity under `data/node-policy/`. Generated client files, build
caches and downloadable node images are excluded.

```sh
sh ctl backup /secure/orem.orem
sh ctl restore /secure/orem.orem /opt/orem-restored
```

Each command reads the passphrase from stdin. Restore requires a new directory
and verifies the encrypted archive before publishing it. Start the controller
from the restored checkout after checking its hostname and local ownership.
Restoring an older backup explicitly authorizes registered upgraded agents to
advance their policy versions above their saved high-water marks. The restored
accounts, grants and routes are the point-in-time state in that backup. Changes
made after it, including revocations and new registrations, are not reconstructed.
Keep external signing keys, sites and native node state separately if they are
outside this checkout. If using a privately hosted image archive, restore or rebuild it before
distributing install commands. GHCR users can reference the published image tag.

Controller mutations and deployment share a Linux file lock. The user and route
transactions run in Go from both the panel and `ctl`, and interrupted exports
are regenerated from the committed registry before another mutation. Operation
receipts let the panel recognize previously committed account changes after a
restart. An interrupted route verification is rolled back to the committed
catalog and requires a fresh review after the exit confirms recovery.

| Directory | Owner | Backup and recovery |
| --- | --- | --- |
| `.state/` | `ctl` and the optional panel | Back up `.state/users` for credentials, access status, route grants and subscription tokens. Back up `.state/routes.conf` if present. Startup recreates deployment markers. Leave transient locks out of backups. |
| `data/` | Caddy | Back up the directory, including certificate keys, ACME account state, and any private Caddy or panel authentication files under it. A socket is recreated by its service. |
| `clients/` | Generated by `sh ctl client` | Skip it in backups. Treat the exports as secrets while they exist. |

`sh ctl client` rebuilds the exports for each enabled user's allowed routes
and removes stale generated files. It also updates the top-level exports for
`default`. Regeneration keeps the saved credentials and needs no proxy restart.

Also back up `.env`, custom public site files, and operator-owned routing files.
Keep the matching source revision, image versions, private Caddyfile, Compose
override and any private `.env.alerts` settings with the backup. For authenticated
relays, keep the receiver and entry settings, TLS keys and certificates, and
any retired-ingress firewall rules. Stop the panel service
and its bridge socket, pause manual `ctl` commands, and wait for any active
account command to finish before backing up. Stop the stack with `sh ctl down`
for a consistent certificate backup.

Restore the matching files together, then restore their ownership and
permissions. Start the stack and restart the panel and bridge if used.
Regenerate `clients/` from the saved registry. Changing the hostname also
requires updating DNS, TLS routing, and the panel's configured public hostname.

Deploy from a reviewed Git revision or an archive produced by `git archive`.
Keep the release revision with the backup. If preparing a release from Windows,
use the archive so the Linux shell scripts retain their LF line endings.

Review dependency changes, update the image/plugin pins, then run `validate` and
`up`. Keep NaiveProxy client cores updated independently. `up` rebuilds from the
Dockerfile but does not automatically select newer dependency versions. For a Compose rollback, restore the previous source and image versions, then
recreate only the previously selected services. Preserve certificate data and
the current account and route state. Native node activation has its own
automatic rollback mechanism.

To replace a person's credentials, run `sh ctl user password-rotate NAME` or
use **Replace proxy password** in the account menu. The existing subscription
URL serves the updated profiles on refresh. Distribute new individual links
to clients using manually imported profiles.
