# OREM

OREM is a self-hosted proxy routing stack. Build direct and multi-hop routes
between managed relay and exit nodes using Naive Proxy, VLESS with REALITY,
Trojan, and Hysteria 2. Manage users, route access, health checks and traffic
statistics and sequential native node updates in the web panel. Each user's subscription contains their allowed
routes and enabled protocols.

![OREM Setup in Streamer mode, showing relay chains and two exits](assets/orem-setup.png)

## Quick start

On a Linux VPS with Docker Engine and Compose v2, point a domain at the VPS
and allow inbound TCP ports 80 and 443. From the project directory, run:

```sh
sh ctl setup
```

Enter your hostname and Let's Encrypt contact email when prompted. Setup
starts Caddy and Traefik and creates the first account, `default`.
Register native nodes from Setup to create routes with all four protocols.
See [managed nodes](docs/exit-nodes.md) for private links and listener ports.

## Guides

- [Running OREM](docs/running.md) covers configuration, user management, updates and recovery.
- [Web panel](docs/users-panel.md) covers Setup, route access and subscriptions.
- [Managed nodes](docs/exit-nodes.md) covers registering and updating relays and exits.
- [Relay deployment](docs/relays.md) covers relay enrollment, chained routes and certificate renewal.
- [Clients](docs/clients.md) covers desktop and Android setup.
- [Decoy site](docs/decoy-site.md) covers hosting a public page on the same hostname.
- [Architecture](docs/architecture.md) and [development](docs/conventions.md) cover how the stack works and how to change it.

See [LICENSE](LICENSE) and [NOTICE](NOTICE).
