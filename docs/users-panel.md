# Optional users panel

Set `STACK_PANEL=on` in the exit's `.env` and run `sh ctl up`. Compose builds
the panel from `apps/internal/panel/` and publishes it on host loopback. Set
`STACK_UID` and `STACK_GID` to the numeric owner of `.state/` and `clients/`.
The panel calls the same `ctl` commands as the operator.

From your workstation, open an SSH tunnel and visit `http://127.0.0.1:8090/`:

```sh
ssh -N -L 8090:127.0.0.1:8090 operator@exit.example.com
```

## Optional HTTPS access through Caddy

Use a [private Caddy override](decoy-site.md). On the public site add:

```caddyfile
redir /panel /panel/ 308
handle_path /panel/* {
    basic_auth {
        operator REPLACE_WITH_PASSWORD_HASH
    }
    reverse_proxy panel:8090
}
```

Generate the hash with `caddy hash-password`. For authenticated relay ingress,
base the override on `deploy/exit/caddy/enrollment.Caddyfile` and preserve its
private listener and renewal endpoints.

## Setup view

Open **Setup** to see the configured paths from Users to each exit.
Drag the canvas to pan. Use the wheel or zoom controls to change the scale,
and **Fit** to show the whole graph. Select a node to open its details and
routes. Select **Users** to see all configured paths. The node drawer also
shows registered exits with no route and their policy status.
On native managed nodes, use **Add → Add node** to register a host and copy its
installation command. Choose a role first, then configure the public hostname
and website origin for exits. Expand **Network ports** to change defaults.
Continue to access selection, register the node, then copy and run the install
command. The dialog shows the applied policy when the agent connects. Closing
the dialog leaves the registration intact.
See [reusing a website on the exit hostname](decoy-site.md#reuse-the-sites-public-hostname-with-traefik).
Use **Add → Add route** to choose an ordered set of relays and
the destination exit. Select **Enable Hysteria 2** to add a UDP profile alongside Naive Proxy. Setup checks the public profiles before
adding the route to subscriptions. Use **Reconfigure path** to verify a
replacement on spare ports while preserving the route ID and subscription URL.

### Update nodes

Open **Setup → Updates** to select registered native nodes and choose a published
release from the configured container registry (GHCR by default). Setup resolves the node image digest automatically.
The dialog displays the installed short SHA, queue progress and per-node result.
Select one node or several. The controller updates one at a time, places its
own native exit last, and stops on a failed activation. The queue survives a
controller restart and continues when the dialog is closed. Older agents need a one-time bootstrap before appearing
as available. See [the upgrade instructions](exit-nodes.md#update-enrolled-nodes).

### Global protocols

Use the **Hysteria 2** menu in the Setup toolbar to enable or disable UDP profiles across all managed protocol routes. NaiveProxy stays
enabled. Disabling a protocol removes its public and transit listeners from
signed node policies, hides its profiles from subscriptions and skips its
health checks. Existing route reservations and credentials are reused when
the protocol is enabled again.

Setup rejects a change that would empty a currently usable subscription.
Check the listed accounts in Users and enable a remaining protocol in their
subscription filters before retrying. Existing empty subscriptions and
disabled accounts do not block changes.

Update the native agents before changing individual protocols. Setup lists
nodes that have yet to acknowledge the requested policy. An offline node can
continue using its previously applied configuration until it reconnects.
Disabling Hysteria stops its process. Naive connections remain active.

The following legacy controls apply to older Compose deployments. Use **Add entry** for a relay that forwards to the
exit, **Extend route** to prepend an entry to an existing path, and **Edit** to
change a relay route, including the original Two-hop profile. In the route review, expand a relay and select
**Standalone Docker** or **Existing Traefik**. Check the upstream, listen port
and, for Traefik, the TLS hostname, Docker network and entrypoint. **Copy relay
command** copies the displayed command for that host. Run the commands
starting with the relay closest to the exit. Saving in the panel records the
route separately. With [one-command enrollment](relays.md#one-command-enrollment)
configured, generate a first-hop invitation before copying the command. Saving
checks the enrolled entry before publishing it. Without enrollment, the
copied command sets up a transparent relay.
The graph shows saved configuration. Managed exits accept direct routes.
Relay paths terminate at the stack exit.


### Node IDs, display names and route codes

These labels refer to three different values:

| Label | Purpose | Example |
| --- | --- | --- |
| **Node ID** | Permanent registration identity, also used in the agent service name. | `archive-exit` |
| **Display name** | Editable name shown in Setup and the graph. | `Archive exit` |
| **Route code** | Optional short code shown on the graph and used in profile labels. | `ARC` |

Register a server with its **Node ID**. In **Edit node**, change its display
name or route code; the Node ID is read-only. Route codes accept 1–12 Unicode
code points: letters, digits, emoji, spaces, dots and hyphens, for example
`🇫🇮 FINLAND` or `🇩🇪`. A flag counts as two code points; joined emoji may use
several. Codes must be unique. Control characters, bidirectional formatting
and file/record delimiters are rejected. A code must include a letter, digit
or emoji. Letter case is preserved; surrounding spaces are trimmed.
The technical Node ID remains unchanged.
A relay uses one route code for all its listener
ports at the same IP address.

The graph uses node codes in hop order, with display names or addresses for
nodes without a code. Subscription entries prepend the protocol, for example
`Naive--B2B-HC-ARC` or `Hysteria2--B2B-HC-ARC`. Individual copied links retain their
existing naming. Where chains differ only in ports, OREM adds the first
distinguishing port. The full path remains available in the route drawer.
Clearing a route code uses the node display name or address in paths through
that node. Node IDs, route identifiers, credentials and subscription URLs stay the
same. Refresh the existing subscription to pick up new profile names.

The CLI accepts the same values with
`sh ctl route node-label NODE "Display name" CODE`. Omit `CODE` to keep the
current route code, or pass an empty argument to clear it.

### Automatic route paths

Routes have no editable display name. Setup, route selection and profile sharing
show the ordered path, for example `HCH › FINLAND`. Each node contributes its
route code, or its display name or address when no code is set. Parallel paths
through the same nodes include a distinguishing port.

New routes receive an automatically generated technical ID. Existing IDs,
credentials, user grants and subscription tokens are preserved. Reconfiguring a
path or editing a node changes its generated caption, not its identity. Old
saved route labels are ignored for display; no state migration is required.

## Allowed routes

With [authenticated route ingress](relays.md#authenticated-transport)
enabled, **Allowed routes** in the user's menu controls both connection access
and which profiles appear in that user's picker and subscription. **Allow all
configured routes** includes future routes. A selected list keeps its route
IDs across name changes. An explicit selection grants those routes on remote
exits as well. Accounts using **Allow all configured routes** still inherit
the default membership of each remote route. Open streams can drain after a route is removed,
while new streams through that route are denied. See [relay deployment](relays.md#authenticated-transport)
for ingress setup and the matching CLI commands.

## Replace a proxy password

Use **Replace proxy password** in the account menu or run
`sh ctl user password-rotate NAME`. Existing tunnels can continue. The old
password is rejected on new CONNECT requests. The existing subscription URL
serves the replacement profiles on refresh. Users with manually imported
profiles need the updated links.

## Private subscriptions

**Share** opens a QR code and copy controls for the user's private subscription
or an individual profile. Choose **Profile**, then the connection to share
from the dropdown grouped by route under the QR code. Copy the link or download
the QR image as a PNG. Both contain private access credentials.
Opening the dialog only reads the existing subscription; use **Create subscription**
if a subscription was revoked. Use the row menu to replace or revoke it. The
equivalents over SSH are:

```sh
sh ctl user subscription NAME
sh ctl user subscription-rotate NAME
sh ctl user subscription-revoke NAME
```

Creating or copying reuses the same URL until you replace or revoke it. The
feed contains all configured routes for unrestricted users and the selected
profiles for restricted users.
Renaming preserves the URL, disabling pauses it, and removing the account
invalidates it. The token is backed up as part of `.state/users`.

To publish feeds, add a separate route to the private Caddyfile. Put it outside
the authenticated `/panel/*` route. Keep the path unchanged so the panel can
match it. If you enable access logging, omit this route from the log because its
path contains a bearer token. The panel sets `Cache-Control: no-store`.

```caddyfile
log_skip /subscriptions/*
handle /subscriptions/* {
	reverse_proxy panel:8090
}
```

The optional panel service must be running to refresh feeds. Treat the URL like
a password. Anyone holding it can fetch the credentials. Replacing or revoking
the URL stops future downloads. For credentials already downloaded, disable the
user or replace their proxy credentials. See [subscription imports](clients.md#subscriptions).

## UI preview

Open the [UI kit catalog](uikit/index.html) to browse components, patterns,
and interactive previews of the panel. From the repository root, run
`python3 -m http.server 8765 --bind 127.0.0.1` and open
`http://127.0.0.1:8765/docs/uikit/index.html`.

The [Users preview](uikit/orem.html?view=users) and
[Setup preview](uikit/orem.html?view=setup) use sample accounts and nodes.
Add `&layout=parallel` for parallel entries or `&naming=three-hop` for route code
examples. The catalog also has separate reconnection, large graph and two-exit
studies. Most changes reset on refresh; the route code example keeps its sample
codes in session storage.

## Subscription protocols

Toggle the protocol chips in each user's row to choose which profiles their
subscription includes. Changes appear on the next subscription refresh.
Existing accounts include every protocol by default. Previously imported
profiles remain usable. This setting filters the feed only.
The panel rejects changes that would remove the last visible profile from
a working subscription. Enable a replacement protocol first. Both chips in
that row are locked while the change is saved.
On mobile the chips appear below the user's name, with traffic next to the name
and the account menu beside the status switch. At intermediate widths the
creation date moves below the name. Preferences are stored in
`.state/subscription-protocols/`, keyed by the stable account login, and are
included in controller backups.
