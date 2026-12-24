# OREM

OREM is an experimental self-hosted multi-hop proxy orchestrator for managing
relay and exit nodes across multiple servers. It supports [Naive Proxy](https://github.com/klzgrad/naiveproxy),
[VLESS with REALITY](https://github.com/XTLS/Xray-core),
[Trojan](https://github.com/trojan-gfw/trojan) and
[Hysteria 2](https://github.com/HyNetworks/hysteria), with direct connections
or chains of relays.

The web panel lets you add nodes, connect them into routes and choose which
routes each user can access. It also checks connections, shows traffic usage
and updates managed nodes one at a time. Users import their routes through a
subscription, with a choice of protocols for each account.

![OREM Setup in Streamer mode, showing relay chains and two exits](assets/orem-setup.png)

## Quick start

On a Linux VPS with Docker Engine and Compose v2, point a domain at the VPS
and allow inbound TCP ports 80 and 443. Run this from the project directory.

```sh
sh ctl setup
```

Setup asks for your hostname and a contact email for Let's Encrypt, then
starts Caddy and Traefik and creates the `default` account.

To manage more servers, enable the [web panel](docs/users-panel.md) and add
nodes from Setup. Managed nodes can serve all four protocols. The
[managed node guide](docs/exit-nodes.md) explains private links and the ports
to open on each host.

## Guides

- [Running OREM](docs/running.md) for configuration, accounts, updates and recovery.
- [Web panel](docs/users-panel.md) for Setup, route access and subscriptions.
- [Managed nodes](docs/exit-nodes.md) for installing and updating relays and exits.
- [Relay deployment](docs/relays.md) for relay enrollment, chained routes and certificate renewal.
- [Clients](docs/clients.md) for desktop and Android setup.
- [Decoy site](docs/decoy-site.md) for serving a website on the proxy hostname.
- [Architecture](docs/architecture.md) and [development](docs/conventions.md) explain how the stack works and how to change it.

## License

OREM is source-available under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE).
It uses the [MITNC-1.0 template](https://github.com/the-shop/mitnc/tree/c60939f0d38bcd3368c16680de33d2cf96adb87a),
which excludes Anthropic from the license grant and reserves rights against
its use of the work.
Previously published MIT-licensed revisions retain their original terms.

### Credits and third-party components

Traefik service conventions and the shell-wrapper approach originate from
[traefik-compose-generator](https://github.com/keshon/traefik-compose-generator/tree/b54c3786b438e1e0a254b1b100c3314b54923314)
by Innokentiy Sokolov, originally released under MIT in 2025.

The panel uses qrcode-generator 2.0.4 for QR codes, copyright (c) 2009
Kazuhiko Arase. Its MIT license is included in [qrcode.js](apps/internal/panel/web/scripts/qrcode.js).
Caddy, Traefik, klzgrad/forwardproxy, sing-box, Xray and Hysteria retain their
respective upstream licenses. The OREM license covers OREM-owned material.
