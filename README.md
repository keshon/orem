# OREM

OREM is a self-hosted NaiveProxy stack for building routes through one or more
relays to an exit of your choice. Use the web panel or `ctl` to manage users
and route access. Each user's subscription contains their allowed routes.

![OREM Setup in Streamer mode, showing relay chains and two exits](assets/orem-setup.png)

## Quick start

On a Linux VPS with Docker Engine and Compose v2, point a domain at the VPS
and allow inbound TCP ports 80 and 443. From the project directory, run:

```sh
sh ctl setup
```

Enter your hostname and Let's Encrypt contact email when prompted. Setup
starts Caddy and Traefik and creates the first account, `default`.

## Guides

- [Running OREM](docs/running.md) covers configuration, user management, updates and recovery.
- [Web panel](docs/users-panel.md) covers Setup, route access and subscriptions.
- [Managed nodes](docs/exit-nodes.md) covers registering relays and exits.
- [Relay deployment](docs/relays.md) covers relay enrollment, chained routes and certificate renewal.
- [Clients](docs/clients.md) covers desktop and Android setup.
- [Decoy site](docs/decoy-site.md) covers hosting a public page on the same hostname.
- [Architecture](docs/architecture.md) and [development](docs/conventions.md) cover how the stack works and how to change it.

See [LICENSE](LICENSE) and [NOTICE](NOTICE).
