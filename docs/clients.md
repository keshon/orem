# Clients

The helper writes private profiles under `clients/NAME/`. Direct access
produces `naive.json` and `share-link.txt`. Run `sh ctl user link NAME` to display
the account's allowed links, or pass a route ID to show one link. Transfer
profiles privately. The JSON is the upstream NaiveProxy command-
line configuration; the share link uses `naive+https://` for compatible GUI clients.
Import support can vary by client release; use manual entry when needed.

### Optional two-hop profile

After deploying the entry relay, set `RELAY_ADDRESS` to its IPv4 address in the
exit stack's `.env`, then run `sh ctl client`. Users allowed to use the relay get
`share-link-2hop.txt`. When both routes are allowed, `sh ctl user link NAME` lists
Direct first and the original relay second. Both profiles use the same credentials.
Before the first managed edit, clearing `RELAY_ADDRESS` and regenerating removes
the legacy relay export. A managed `relay` entry takes precedence over that setting.

After import, verify that the server is the relay address, the port is `443`,
and SNI is the original `NAIVE_DOMAIN`. Keep certificate verification enabled.
In Exclave, enable **UDP over TCP** on the new profile explicitly, including
after duplicating a working profile. The `singuot=true` flag exposes the toggle.
The upstream CLI JSON remains a direct profile.


If the stack uses [named routes](running.md#named-routes), the subscription also
lists those profiles. Each relay profile uses its first relay endpoint and the
exit's TLS hostname as SNI. In the panel, **Share → Profile** selects one allowed route and protocol.
**Subscription** provides the URL for importing the allowed set. Both modes
provide a QR code and copy controls.

Subscription profile names use `Protocol--RELAY-EXIT`, including every relay
in order. For example, `Naive--HCH-ABS-GER`. Direct profiles use the exit
code only. Without a code, the node display name or address is used. Individual
share-link captions also follow the generated path. Changing a caption does not
change credentials, route IDs or the subscription URL.

### Subscription appearance

Open **Setup → Subscriptions** to set the global subscription title and profile
name format, path separator and path order. The defaults are `OREM`, `{protocol}--{path}`,
`-` and **Relays → exit**. The path is built from the actual route nodes before the full name is
formatted; node names containing hyphens are not split. The live preview
uses existing routes; identical names produce a warning but can be saved.

| Variable | Value |
| --- | --- |
| `{protocol}` | `Naive`, `VLESS`, `Trojan` or `Hysteria2` |
| `{path}` | Relay and exit codes using the selected order and separator; just the exit for direct profiles |

For example, separator ` → ` and format `{protocol} · {path}` produce
`VLESS · HCH → ABS → GER`. Direct profiles become `VLESS · GER`.
Choose **Exit → relays** to display the full sequence in reverse:
`VLESS · GER → ABS → HCH`. This changes names only, never traffic direction.
The separator is literal text of up to 16 characters, including spaces; it may
be empty. Only `{protocol}` and `{path}` are substituted in the full name.
Unknown or unmatched braces are
rejected. Other text is literal. **Restore defaults** fills
all settings with defaults; **Save changes** applies them. Cancel leaves the
saved settings unchanged.

Clients receive new names on their next subscription refresh. Share links and
QR profiles use the same format. Subscription title support varies by client;
Unicode titles are sent as base64-encoded `Profile-Title` metadata. The settings
are stored in `.state/subscription-appearance.json`, included in controller
backups. They do not change route IDs, credentials, connection parameters or
subscription URLs. Saving appearance does not rewrite existing files under
`clients/`; the next `sh ctl client` or normal export uses the saved format.
Older settings retain forward order and use `-` when no separator is set. Stored formats containing the
retired `{exit}` variable use the default name format while preserving the
subscription title, so subscriptions remain available. Edit and save the new
format in Setup.

## Desktop

Use [v2rayN releases](https://github.com/2dust/v2rayN/releases), which supports the
NaiveProxy core. Install or update that core through the client's supported
mechanism, then import `share-link.txt` or add a NaiveProxy profile manually:

- Server: your `NAIVE_DOMAIN` value.
- Port: `443`.
- Transport: HTTPS / HTTP2, with certificate verification enabled.
- Username and password: embedded in that person's private client export.

Select the profile and enable the appropriate proxy or TUN mode. System proxy
mode only covers applications that honor the system proxy. For Discord voice, use TUN mode and a Naive profile with the sing-box core.
Enable UDP over TCP (UoT v2) in the profile and keep the HTTPS transport.
The public connection uses TCP 443. Caddy authenticates the request and
forwards the UoT stream to the internal relay. The relay needs nftables
support in the host kernel and sends UDP packets to their public destinations.

Alternatively download the current [upstream NaiveProxy binary](https://github.com/klzgrad/naiveproxy/releases),
place the JSON alongside it and run:

```sh
naive clients/default/naive.json
```

On Windows the executable is `naive.exe`; use the actual path to the transferred
JSON. It listens only on `127.0.0.1:1080` as a SOCKS5 proxy.
Use your own account name in place of `default`. The original top-level exports
remain available for the default account on existing installations.

## Android

The [upstream project](https://github.com/klzgrad/naiveproxy#download-naiveproxy)
links Exclave, husi and NekoBox as Android integrations. Install a compatible
client and its NaiveProxy plugin where required. Obtain downloads from those
project links, not an unrelated app with the same name.

Import the share link, or enter the same hostname, port and credentials manually.
Use HTTPS rather than QUIC for this stack, then enable Android VPN mode and grant
the system VPN permission. Native managed routes can also publish VLESS with
REALITY, Trojan and Hysteria 2 profiles. Choose a client that supports the
profile's protocol. The following Exclave instructions apply to Naive Proxy.

For voice, open About and long-press the app version to enable developer mode.
Open Settings → Misc settings → Experimental flags, add `singuot=true` on its own line, then
turn on **Enable UDP over TCP** in the Naive profile and reconnect the VPN.

## Subscriptions

Copy your private subscription URL from the operator. In v2rayN, add it under
**Subscription group → Subscription group settings**, then update the group.
In Exclave, create a **Subscription** group, set its type to **Raw**, paste the
URL, and update it.

Check that the list matches the routes your operator assigned. A relay profile
uses the entry address and configured port, with the exit's TLS hostname as
SNI. Refresh the same subscription URL after a route change. Verify UDP over TCP in Exclave after import
and after refreshing the group. Client-side routing rules remain in the client.

## Split tunneling for Russian sites

Apply these rules on the device after importing your NaiveProxy profiles. The
same rules work with the one-hop and two-hop profiles. Destinations matched by
a direct rule see your ISP's public IP. Proxied destinations see the exit VPS IP.

### v2rayN on Windows

1. In **Settings → Regional presets**, select **Russia** to use the RunetFreedom
   geo sources.
2. In **Settings → Routing settings**, select **Всё, кроме РФ**. If the preset
   is missing, create a ruleset and use **Import rules from URL** with the
   [preset JSON](https://raw.githubusercontent.com/runetfreedom/russia-v2ray-custom-routing-list/main/v2rayN/all_except_ru.json).
   Save and select that ruleset.
3. Review the bundled rules. The preset also bypasses private networks and
   BitTorrent, and blocks ads. Disable the BitTorrent and ad rules if you want
   those connections to follow the proxy default.
4. Keep **TUN mode** enabled if the rules should apply to apps that ignore the
   system proxy.

See the [v2rayN routing settings](https://github.com/2dust/v2rayN/wiki/Description-of-some-ui#路由设置).

### Exclave on Android

1. In **Settings**, set **geosite.dat URL** to
   [RunetFreedom geosite.dat](https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat)
   and **geoip.dat URL** to
   [RunetFreedom geoip.dat](https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat).
   Update both assets.
2. In **Route**, create two enabled rules with outbound **Bypass / Обход**.
   Put `geosite:ru-available-only-inside` in the **Domain** field of the first
   rule and `geoip:ru` in the **IP** field of the second.
3. Keep unmatched traffic on **Proxy** and reconnect in VPN mode. Place explicit
   proxy exceptions above the bypass rules if an app such as Discord or Telegram
   must always use the tunnel.

See the [Exclave routing guide](https://github.com/ExclaveNetwork/Exclave/wiki/Route).

With either profile connected, open a site covered by the bypass rules and an
unmatched site. Check the client log for `direct` or `bypass` on the first
connection and `proxy` on the second. To return to full tunneling, select your
previous routing ruleset in v2rayN or disable the two bypass rules in Exclave.

## Verification

With the upstream client running on local SOCKS port 1080:

```sh
curl --fail --proxy socks5h://127.0.0.1:1080 https://example.com/
curl --fail --proxy socks5h://127.0.0.1:1080 https://api.ipify.org
```

The first checks an authenticated tunnel to an external HTTPS site. The second
should return your VPS's public exit IP; the third-party service sees that IP.
Use your own endpoint instead if preferred. `socks5h` asks the proxy side to
resolve destination hostnames. Test from each network where you need access.

Also disconnect the profile and verify the selected client's intended failure
behavior. A browser loading the public website alone does not test the proxy.
