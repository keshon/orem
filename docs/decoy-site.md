# Serve a decoy site through Caddy

## Native managed exits

In **Setup → Add → Add node**, choose an exit role. **Exit hostname** is the
public DNS name for the proxy and website. **Website origin** is where Caddy
fetches the site. Leave it empty for the default page, or enter one of:

- A distinct HTTPS origin with a valid TLS certificate.
- An HTTP origin on the exit's loopback interface, for example
  `http://127.0.0.1:13000` or `http://[::1]:13000`. Select a port from 1024
  to 65535 outside OREM's listener ports. Bind only the intended web app to
  the origin port.

Use the origin URL without a path, query, credentials or trailing slash.
The public hostname remains HTTPS. For loopback origins the app receives
the public hostname and the forwarded HTTPS scheme. Avoid pointing the
origin at the public ingress or an endpoint that forwards back into OREM.

The public Caddy listener and REALITY fallback serve that origin. Trojan and
Hysteria 2 use the same site through a loopback-only HTTP listener at
`127.0.0.1:9446`. The fallback listeners reject CONNECT and OREM management
paths. Existing relay listeners pass traffic transparently to the exit.

For an enrolled exit, keep its existing registration and state. If
`webUpstream` is missing, back up its private
`/opt/orem/nodes/<id>/registration.json`, set that field to the
website origin on the exit, and restart `orem-node-<id>.service` after updating
the agent [release](exit-nodes.md#update-enrolled-nodes). Use the same registration file for subsequent upgrades.
If the site becomes unavailable, restore the previous registration and restart
the service.

Verify the public website and ordinary HTTPS requests on the REALITY and Trojan
ports. An HTTP/3-capable client can verify the Hysteria masquerade. Verify that
the same fallback ports reject proxy CONNECT and private management paths.

### Reuse the site's public hostname with Traefik

Update the controller and use an enrollment image from a release that supports
loopback HTTP origins before registering the exit. Check that Traefik already
has a watched file-provider directory, as described in
[Existing Traefik](exit-nodes.md#existing-traefik).

1. Confirm the site container's HTTP port. Back up its Compose file and existing
   Traefik router configuration. Keep the existing public HTTPS router available
   for rollback.
2. Add a loopback-only port mapping to the existing website service, for example
   `127.0.0.1:13000:3000`. Recreate only that service and verify the site locally
   with `curl -fsS -H 'Host: site.example.com' http://127.0.0.1:13000/`.
3. Register the exit with the site's current hostname, **Existing Traefik** and
   the loopback origin URL. Run the generated command on the exit in a
   maintenance window. The installer publishes a Traefik TCP passthrough
   router for that hostname so Caddy can handle the site and proxy on TCP 443.
   Caddy issues its certificate using TLS-ALPN-01 on that passthrough connection;
   Traefik keeps HTTP-01 for the other sites. The hostname must reach the server
   directly, without a CDN terminating TLS. See the TLS challenge prerequisite in
   [Existing Traefik](exit-nodes.md#existing-traefik).
4. Disable the website's old HTTPS router for this hostname once the OREM ingress
   is ready. Keep the website container and its loopback HTTP mapping running;
   OREM forwards ordinary requests to that origin. If this container serves only
   this hostname, set its `traefik.enable` label to `false` and recreate only that
   service. For a container serving several names, remove only the router for
   the OREM hostname. Do not change routers for other sites. Keeping both the
   terminating HTTP router and the TCP passthrough router can leave CONNECT and
   relay control requests going to the website instead of OREM.
5. Verify the public site, then add and test a route in Setup. If switching fails,
   stop the new node service and move only its `orem-<id>.toml` file out of
   Traefik's watched directory. Restore the website's previous router labels and
   recreate only that service. Verify the site again. Keep the node's
   registration and state for a retry.

## Compose exits

The bundled decoy site lives under `deploy/exit/site/`. Replace its files to
serve your own static site. If the site runs as a separate HTTP service, attach
it to the same Docker proxy network as Caddy and use it as the website
upstream.

Traefik passes TLS to Caddy. Caddy handles authenticated proxy requests and
serves the decoy site for ordinary web requests.

## Use a separate site service

Attach the site container to the shared network with an alias such as
`decoy-site`. The service can listen on an internal port without publishing
it to the host. Check that Caddy can reach it from the proxy checkout:

```sh
docker compose exec -T naive wget -q -O /dev/null http://decoy-site:8080/
```

Save the deployed Caddyfile before editing. In the public site block, replace
the static website handler with:

```caddyfile
encode gzip
reverse_proxy decoy-site:8080
```

Keep the CONNECT authorization, TLS, and any panel, subscription, or relay
handlers in place. If an authenticated relay should serve the same site, use
the same website upstream in its private listener.

Validate the candidate using the running container's Caddy build:

```sh
docker compose exec -T naive caddy validate --config - --adapter caddyfile \
  < deploy/exit/caddy/Caddyfile.next
```

The example assumes the default Compose configuration. If you use an override,
validate and update the Caddyfile it actually mounts. Keep private deployment
details outside the repository. Apply the validated configuration during a
maintenance window. Recreating Caddy can interrupt active tunnels.

## Verify and roll back

Check the public HTTPS response and a known page or asset. Then test the panel
if enabled, Direct, and every relay profile. See [client verification](clients.md#verification).

Update the decoy container independently for routine site releases. If the new
upstream fails, restore the saved Caddyfile and reapply it. The bundled static
files remain available as a fallback.
