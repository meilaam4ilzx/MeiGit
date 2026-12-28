# MeiGit — Complete Architecture & Delivery Blueprint

## 1. Core Stack Decisions

| Decision | Options Considered | Chosen | Reason |
|---|---|---|---|
| **UI Stack** | Tauri v2 vs Slint / egui / Iced | **Tauri v2 + Preact + embedded Inter/JetBrains Mono** | Reaches Linear/Raycast-grade typography & GPU `transform`/`opacity` motion with zero bundled Chromium (WebView2 on Windows, WebKitGTK 4.1 on Linux). Native UI toolkits are lighter but much harder to match typography/animation craft. |
| **Git Engine** | `git2` (libgit2) vs controlled Git CLI subprocess | **Controlled Git CLI (`meigit-git`)** | Built-in Git LFS support, zero OpenSSL/libgit2 C cross-build risk, smaller binary (~2–4 MB saved), safe allowlisted subcommands (no force-push or `reset --hard` exposed). |
| **Enforcement & Host** | Self-hosted Forgejo + Rust hook/sidecar vs GitHub Pro + Relay vs GitHub Pro direct | **Forgejo + `meigit-hook` (`pre-receive`) + `meigit-server`** | Single-choke-point enforcement against plain `git` bypass, zero external accounts for collaborators, unlimited LFS limited only by disk. |
| **Dependency Mapping** | tree-sitter C grammars vs pluggable regex/lexer adapters | **Pluggable `LanguageAdapter` trait (Rust, JS/TS, Python, C#, Generic)** | Avoids 5–15+ MB of compiled C grammars while supporting mixed-language repos. |
| **Activity Log Store** | Repo JSONL + server authority vs Git notes vs SQLite client | **Server-assigned monotonic `ACT-XXXX`, Ed25519-signed + SHA-256 `prev_hash` chain (`meigit-server` + `activity.jsonl` mirror)** | Prevents concurrent ID collisions and forged entries; avoids heavy SQLite C dependency on desktop client. |
| **Secret Storage** | OS keychain vs plaintext config | **Windows Credential Manager / Linux Secret Service + Argon2id/XChaCha20-Poly1305 encrypted fallback file** | Zero plaintext secrets ever, even on headless Linux. |

## 2. Lightweight Budgets & Measured Linux Numbers

| Metric | Windows 10/11 Target (WebView2) | Linux Target (WebKitGTK 4.1) | Measured on CachyOS Wayland (Dec 2026) |
|---|---|---|---|
| Stripped binary size | ≤ 10 MB | ≤ 10 MB | **`8.3 MB`** (`meigit-desktop`, embedded UI + fonts), **`2.2 MB`** (`meigit-hook`), **`2.0 MB`** (`meigit-server`) |
| Frontend bundle | ≤ 40 KB gz JS | ≤ 40 KB gz JS | **`17.03 KB` gz JS**, **`3.19 KB` gz CSS**, 268 KB embedded fonts (Inter + JetBrains Mono) |
| Installer size | ≤ 15 MB (NSIS/MSI) | ≤ 18 MB (.deb/.rpm), ≤ 90 MB (AppImage) | Built via CI tag release (`dpkg`/`rpmbuild` not installed locally on CachyOS) |
| Idle RAM (RSS) | ≤ 90 MB | ≤ 130 MB *(aspirational)* | **Exceeds target on WebKitGTK 2.54.4 Wayland:** main `222 MB` + `WebKitNetworkProcess` `64 MB` + `WebKitWebProcess` `255 MB` (summed RSS includes shared GTK/Mesa/WebKit pages; native Slint/Iced UI is the fallback if strict <50 MB Linux RAM is required) |
| Cold start to interactive | ≤ 450 ms | ≤ 650 ms | Launched cleanly and stayed alive < 2.5 s check window |
| Idle CPU | < 0.5% | < 0.5% | Event-driven watcher design (zero polling) |
| Motion frame time | ≤ 16.6 ms | ≤ 16.6 ms | CSS `transform` / `opacity` only (`prefers-reduced-motion` honored) |

## 3. Motion Specification

| Element | Trigger | Property | Duration | Easing |
|---|---|---|---|---|
| Page view switch | Tab click | `opacity`, `translateY(6px→0)` | 260 ms | `cubic-bezier(0.2, 0, 0, 1)` |
| Details drawer | Click `Details` | `opacity`, `translateX(24px→0)` | 260 ms | `cubic-bezier(0.2, 0, 0, 1)` |
| Modal / Palette | `Ctrl+K` / Undo / Conflict | `opacity`, `scale(0.98→1)` | 200 ms | `cubic-bezier(0.2, 0, 0, 1)` |
| Status banner | State change | `opacity`, `transform` | 200 ms | `cubic-bezier(0.2, 0, 0, 1)` |
| Button press | Active | `translateY(1px)` | 140 ms | `cubic-bezier(0.2, 0, 0, 1)` |
| Post progress | `Post Selected` | Step label transition | 140–260 ms | `cubic-bezier(0.2, 0, 0, 1)` |

All animations respect `@media (prefers-reduced-motion: reduce)`.

## 4. Packaging, Signing & Auto-Update Plan

- **Windows:** NSIS & MSI via Tauri bundler; Authenticode signing via Azure Artifact Signing (~$10/mo) or OV cert (~$200+/yr) to clear SmartScreen, unsigned + SHA-256 checksums supported for private team v1.
- **Linux:** `.deb`, `.rpm`, and `.AppImage` with runtime deps `libwebkit2gtk-4.1-0`, `libgtk-3-0`, `git`; GPG-signed release checksums.
- **Auto-update:** Tauri signed updater channel for Windows (NSIS) & Linux (AppImage); `.deb`/`.rpm` updates distributed via package repository or signed release notification.
- **Single tag release:** `.github/workflows/release.yml` builds both platforms from one `v*` tag.
