# Self-Hosted Deployment Guide (Forgejo + MeiGit Sidecar + Caddy)

This Docker Compose stack provides true server-side enforcement against plain `git` bypasses, zero third-party account friction for collaborators, automatic TLS via Caddy, and Git LFS limited only by disk.

## 1. Prerequisites
- A small Linux VPS (~\$4–6/mo, 1 vCPU, 1–2 GB RAM, 20+ GB SSD) with DNS A records pointing `sync.example.com` and `git.example.com` to the server.
- Docker Engine + Docker Compose plugin.

## 2. Build the server-side `pre-receive` hook
```bash
cargo build --release -p meigit-hook -p meigit-server
mkdir -p deploy/hooks
cp target/release/meigit-hook deploy/hooks/meigit-hook
chmod +x deploy/hooks/meigit-hook
```

## 3. Start the stack
```bash
cd deploy
docker compose up -d
```

On first boot, `meigit-server` prints:
- A single-use **Owner Invite Key** (`MGIT-...`) — paste it into the MeiGit Desktop App.
- A **Hook Secret** used by `meigit-hook` to call `/v1/actions/allocate`.

## 4. Wire the `pre-receive` hook into Forgejo
In your Forgejo private repository's `hooks/pre-receive` script:
```sh
#!/bin/sh
export MEIGIT_PUSHER_NAME="$GITEA_PUSHER_NAME"
export MEIGIT_PUSHER_ROLE="collaborator" # set "owner" for Owner key
export MEIGIT_OWNER_PUBKEY_B64="<base64 Owner Ed25519 pubkey>"
export MEIGIT_KEY_EPOCH="1"
export MEIGIT_FROZEN="0" # Query your authenticated meigit-server control endpoint for live freeze flag (1 = frozen)
exec /usr/local/bin/meigit-hook
```

## 5. Backups
Schedule a daily encrypted backup of Docker volumes `forgejo-data` and `meigit-state` (e.g., via `restic` or `borgbackup`) to off-box object storage.
