# snibypass-app — Tauri GUI (Persian RTL)

Graphical front-end for `snibypass-core`, chosen over an egui prototype
because Tauri gives full Persian RTL shaping; connection speed is identical
either way (same Rust core).

- `frontend/index.html` — vanilla HTML/CSS/JS, no npm build step. All data
  is real: dashboard polls `get_snapshot` every second, logs stream via the
  `log-entry` event, update/auto-test progress via `progress`.
- `src-tauri/src/main.rs` — Tauri commands wrapping `Engine`
  (start/stop, method, probe, GitHub IP update, add/remove IP, settings
  load/save to the real `config.json`, AUTO-TEST). Errors are shown in
  Persian (admin required, WinDivert.dll missing, port in use, …).
- Config: `config.json` next to the exe (portable) wins; otherwise
  `%APPDATA%\ir.snibypass.app\config.json` on Windows.
- The Windows binary requests Administrator (`requireAdministrator`) since
  the default `mask` method needs it for WinDivert; `off` prompts too —
  use the CLI for an unelevated relay.
- Bundle: NSIS + MSI, WebView2 download bootstrapper, WinDivert.dll/.sys
  (official LGPL-3.0 package, fetched by `scripts/fetch-windivert.ps1`,
  never committed) installed next to the exe.
- Icons are generated from `src-tauri/icons/icon.svg` by
  `scripts/make-icons.py` (binary files are not committed).

Build on Windows: see the workspace README. CI does it automatically
(`.github/workflows/rust-windows.yml` in the repository root).
