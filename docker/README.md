# MeshChat Relay — Docker

This directory contains the Docker configuration for running a MeshChat relay.

## Requirements

- Docker
- Docker Compose
- A public hostname with TLS termination
- A reverse proxy such as nginx

## Configuration

Adjust `compose.yaml`:

- `RELAY_WSS_URL` — public WebSocket URL of the relay
- `TRUSTED_PROXIES` — reverse-proxy address(es), if applicable
- Buffer limits and ports as required

The example binds the HTTP and WebSocket ports to `127.0.0.1`, expecting a
reverse proxy to provide public HTTPS/WSS access.

## Persistent state

The relay runs as an unprivileged user inside the container:

- User: `relay`
- UID/GID: `10001:10001`

All persistent data is stored in the host-side `state/` directory and mounted
at `/app/state` inside the container:

- `buf/` — offline message buffers
- `known_ids.sqlite3` — known-identity registry
- `vapid_key.pem` — relay's push-notification key
- `push_subs/` — push subscriptions

Create the directory and give the relay user ownership before starting:

```bash
mkdir -p state
sudo chown -R 10001:10001 state
```

Keep this directory when updating or recreating the container. It is specific
to this relay; do not share it between separate relay instances.

## Start

From this directory:

```bash
docker compose up -d --build
```

## Update

After pulling changes from the MeshChat repository, rebuild and recreate the
container so it runs the updated application image.

From the repository root:

```bash
git pull
cd docker
docker compose up -d --build --force-recreate
```

The bind-mounted `state/` directory survives container replacement, so the
buffer, registry, push key and subscriptions are retained.

You do not normally need `--no-cache`. Use it only when you specifically need
to force every Docker build step to run again.
