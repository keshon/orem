# OREM

OREM is a self-hosted proxy routing stack. Build direct and multi-hop routes
between managed relay and exit nodes using Naive Proxy, VLESS with REALITY,
Trojan, and Hysteria 2. Manage users, route access, health checks and traffic
statistics as well as sequential native node updates in the web panel. Each
user's subscription contains their allowed routes and enabled protocols.

![OREM Setup in Streamer mode, showing relay chains and two exits](assets/orem-setup.png)

## Quick start

On a Linux VPS with Docker Engine and Compose v2, point a domain at the VPS
and allow inbound TCP ports 80 and 443. From the project directory, run:

```sh
sh ctl setup
```

Enter your hostname and Let's Encrypt contact email when prompted. Setup
starts Caddy and Traefik and creates the first account, `default`.
Enable the optional [web panel](docs/users-panel.md) and register native nodes
from Setup to create routes with all four protocols.
See [managed nodes](docs/exit-nodes.md) for private links and listener ports.

## Guides

- [Running OREM](docs/running.md) covers configuration, user management, updates and recovery.
- [Web panel](docs/users-panel.md) covers Setup, route access and subscriptions.
- [Managed nodes](docs/exit-nodes.md) covers registering and updating relays and exits.
- [Relay deployment](docs/relays.md) covers relay enrollment, chained routes and certificate renewal.
- [Clients](docs/clients.md) covers desktop and Android setup.
- [Decoy site](docs/decoy-site.md) covers hosting a public page on the same hostname.
- [Architecture](docs/architecture.md) and [development](docs/conventions.md) cover how the stack works and how to change it.

## License

OREM is source-available under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE).
The [license template](https://github.com/the-shop/mitnc/tree/c60939f0d38bcd3368c16680de33d2cf96adb87a)
excludes Anthropic and reserves rights against its use of the covered work.
Previously published MIT-licensed revisions retain their original terms.

### Credits and third-party components

Traefik service conventions and the shell-wrapper approach originate from
[traefik-compose-generator](https://github.com/keshon/traefik-compose-generator/tree/b54c3786b438e1e0a254b1b100c3314b54923314)
by Innokentiy Sokolov, originally released under MIT in 2025.

The bundled QR encoder is qrcode-generator 2.0.4, copyright (c) 2009 Kazuhiko
Arase, under the MIT license included in [qrcode.js](apps/internal/panel/web/scripts/qrcode.js).
Caddy, Traefik, klzgrad/forwardproxy, sing-box, Xray and Hysteria retain their
respective upstream licenses. The OREM license covers OREM-owned material.
