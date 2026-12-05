# LAN Gallery

![LAN Gallery](docs/cover.png)

An Eagle plugin that makes your open library browsable from any device on your
local network — an Eagle-style web gallery served straight out of the app.

## What it does

- Auto-starts with Eagle (background-service plugin)
- Click the plugin in Eagle's plugin panel to open the control window:
  **Start sharing** flips a live web gallery on your LAN
- Browse by folders, tags, and search; tap any image for full-size + download
- Two-way: drag-and-drop files onto the gallery to import them into the host
  vault through Eagle's local API (requires a PIN — uploads stay off when open)
- QR code + copyable URL for phones/tablets
- Adjustable port and optional PIN — all inside the panel
- Follows library switches; re-indexes automatically when Eagle modifies the vault

## Install

1. Eagle → plugin panel → install the `.eagleplugin` file (or drop this folder
   into `Eagle/Plugins/`)
2. Restart Eagle — "LAN Gallery" appears in the plugin list
3. Click it → **Start sharing**
4. One-time Windows Firewall prompt may appear — allow on **Private networks**

Open the URL shown in the panel — `http://<your-LAN-IP>:8321` — from any
device on the same network, or scan the QR code. The plugin detects your
machine's LAN address automatically; nothing to configure.

## Privacy

- Binds only to your LAN interface — never the VPN tunnel, never the internet
- The gallery never modifies your `.library` — the one write path is explicit:
  files you drag onto the gallery are imported through Eagle's own local API
- Optional PIN gate; blank = open to anyone on the LAN
- If another gallery service already owns the port, the panel reports
  "Already running" instead of fighting over it

## Security

- Host-header allowlist on every request — blocks DNS-rebinding, the main way
  web pages could otherwise read a LAN service
- Optional PIN: `HttpOnly`+`SameSite` cookie, timing-safe compare; configuration
  writes are loopback-only, so network viewers can never change the PIN
- `nosniff` + `default-src 'none'` on all file responses (SVG can't run script
  in the gallery origin)
- Loopback-only control channel; every request (reads too) requires the
  per-installation secret token from `.ctrl-token` plus a loopback Host/Origin
  — a fixed header alone is never enough
- PIN stored only as a PBKDF2 hash; sessions are HMAC-signed, expiring tokens
  tied to the PIN version (changing the PIN revokes every session); failed
  logins are throttled (5 tries / 10 min → 15 min block) and logged
- Persistent IP/CIDR blocklist with loopback lockout prevention; state-changing
  requests must be same-origin when a browser Origin is present
- Configuration writes (PIN, port, blocklist) are loopback-only — a viewer who
  knows the PIN can never change the PIN or open the vault wider; no
  credentials ever appear in URLs
- Library index caches are isolated per library (content-addressed filename +
  validated library id inside); foreign caches are pruned and stale data is
  never served while the correct index is being built
- Rescan throttled; request bodies capped; no telemetry, no outbound calls

## Building the package

`python tools/pack.py` produces `LAN Gallery.eagleplugin` — a ZIP with only
the required runtime resources, verified to contain no nested installers or
leftover config/cache files. `node tools/selftest.js` runs the cache-isolation
regression tests.

## Requirements

Eagle 4.0+. Windows/macOS. No external dependencies — the server runs inside
Eagle's own Node environment.
