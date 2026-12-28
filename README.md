# MeiGit

A lightweight desktop app (Rust + Tauri v2 + Preact) for small teams to edit code, manage Git, and run commands directly on a shared VPS over SSH — no constant pull/push loop needed. Also ships with an MCP server (`meigit-mcp`) so AI clients can work on the same VPS.

Runs on both Linux and Windows.

## Features

- **Home / Workspace:** terminal-style SSH login (`ssh user@host`, optional `Remember`), project list, start/stop controls for projects with runnable entry files (`start.sh`, `package.json`, `main.py`, `server.js`, `Cargo.toml`, etc.), and a live Server Monitor (CPU, RAM, Disk, Network I/O, uptime, Node version, running processes).
- **Members & History:** tracks who has accessed the VPS and logs add/edit/delete/backup actions across projects.
- **VS Code-style editor:** collapsible file tree, resizable sidebar and terminal, breadcrumbs, file-type color dots, `Ctrl+P` quick open, `Ctrl+Shift+F` project-wide search, `Ctrl+S` save directly to the VPS (with `mtime` conflict checks), and right-click Copy/Cut/Paste/Rename/Delete/Upload/Download/Lock/File History.
- **Git on the VPS:** one-click `git init` for untracked folders, commits tagged with your display name, clickable commit details with unified/side-by-side diff, revert commit, single-file restore, line blame, branches/merge, stash, and release tags with `.tar.gz` archives.
- **Team & utilities:** `Task` tab (issues & comments), commit review comments, soft-locks for sensitive files, `.env` viewer/editor (masked values), Discord webhooks, `.tar.gz` backups (full or single-file restore), and multi-tab terminal (`Ctrl+\``).
- **Sync & Run Client:** for apps or mods that need a local GPU (e.g. Minecraft `./gradlew runClient`), hit `Run Client` to sync VPS code into a local folder you pick (preserving `.gradle`, `build`, `run`, and `.git` caches) and launch it on your machine.
- **MCP (`meigit-mcp`):** 5 stdio JSON-RPC tools (`vps_list_projects`, `vps_list_files`, `vps_read_file`, `vps_write_file`, `vps_run_command`) sharing the app's SSH config.

## Prerequisites

- **Rust** (`rustup`): https://rustup.rs
- **Node.js** 18+ (with `npm`)
- **OpenSSH** (`ssh`, `tar`) — already installed on most Linux distros and Windows 10/11

## Build on Linux

Install system dependencies for your distro:

```bash
# Ubuntu / Debian
sudo apt update
sudo apt install -y libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev pkg-config

# Fedora
sudo dnf install -y webkit2gtk4.1-devel openssl-devel curl wget file libappindicator-gtk3-devel librsvg2-devel pkgconf-pkg-config @development-tools

# Arch / CachyOS
sudo pacman -S --needed webkit2gtk-4.1 base-devel curl wget file openssl appmenu-gtk-module libappindicator-gtk3 librsvg pkgconf
```

Build the desktop app and MCP binary:

```bash
cd apps/desktop
npm install
npx tauri build --no-bundle

# optional: build meigit-mcp
cd ../..
cargo build --release -p meigit-desktop --bin meigit-mcp
```

Output binaries:
- `target/release/meigit-desktop`
- `target/release/meigit-mcp`

To run them directly as `meigit` / `meigit-mcp`, copy them to `~/.local/bin/`:

```bash
mkdir -p ~/.local/bin
cp target/release/meigit-desktop ~/.local/bin/meigit
cp target/release/meigit-mcp ~/.local/bin/meigit-mcp
chmod +x ~/.local/bin/meigit ~/.local/bin/meigit-mcp
```

To generate `.deb` / `.AppImage` packages instead, drop `--no-bundle`:

```bash
cd apps/desktop
npx tauri build
```

## Build on Windows

1. Install **Rust** (`rustup-init.exe`), **Node.js LTS**, and **Visual Studio Build Tools** (check the *Desktop development with C++* workload).
2. Make sure **WebView2 Runtime** is installed (built into Windows 11; grab it from Microsoft if you're on Windows 10).
3. Open PowerShell in the repo root and run:

```powershell
cd apps\desktop
npm install
npx tauri build

# optional: build meigit-mcp
cd ..\..
cargo build --release -p meigit-desktop --bin meigit-mcp
```

Output files:
- `target\release\bundle\msi\*.msi`
- `target\release\bundle\nsis\*-setup.exe`
- Standalone binaries: `target\release\meigit-desktop.exe` and `target\release\meigit-mcp.exe`

*(Tauri `.exe`/`.msi` installers can't be cross-compiled directly from Linux — build on a Windows machine or use `.github/workflows/release.yml`.)*

## MCP Setup

Add this to your AI client's MCP config (replace `<your_user>` with your username and adjust paths if needed):

```json
{
  "mcpServers": {
    "meigit": {
      "command": "/home/<your_user>/.local/bin/meigit-mcp",
      "args": [],
      "env": {
        "HOME": "/home/<your_user>"
      }
    }
  }
}
```

## Local Data & Security

The app stores config under `~/MeiGitProjects/_app_data/config/` (Windows: `%USERPROFILE%\MeiGitProjects\_app_data\config\`):
- `ssh-profile.json`: host, port, user, and display name (no password).
- `secrets.enc.json` + `session.key` (`0600`): encrypted session password when `Remember` is enabled.

**Do not** commit those files, `.env` files, or SSH private keys to GitHub (already ignored in `.gitignore`).

On the VPS, app metadata lives in `<project>/.meigit/`, `<project>/.meigit-backups/`, and `~/.meigit-members.jsonl`.
