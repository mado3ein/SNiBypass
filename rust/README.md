# SNiBypass — Rust rewrite (core + Tauri GUI)

> بازنویسی Rust پروژه‌ی [SNiBypass](https://github.com/mado3ein/SNiBypass) — هسته‌ی
> بهینه و سریع‌تر، با رابط گرافیکی **Tauri** (راست‌به‌چپ فارسی) روی هسته‌ی Rust.
> هر دو نمونه‌ی egui و Tauri ساخته و مقایسه شدند و Tauri انتخاب شد؛ حالا رابط
> گرافیکی به هسته‌ی واقعی وصل است (بدون داده‌ی آزمایشی) و بیلد ویندوز با
> GitHub Actions انجام می‌شود.

A GUI-agnostic Rust rewrite of [SNiBypass](https://github.com/mado3ein/SNiBypass):
a local TCP relay (`127.0.0.1:40443`) with smart multi-IP failover and two
SNI-spoof decoy methods. Same `config.json` format, same methods, same
behaviour — native speed, no Python runtime, one small binary.

## روش‌ها / Methods

| Method | نیاز به ادمین؟ | توضیح |
|---|---|---|
| `mask` (پیشنهادی) | بله — Windows + WinDivert | کلون ClientHello واقعی با SNI ایرانی هم‌طول، خارج از پنجره‌ی TCP (PSH+ACK) |
| `ghost` | بله — Windows + WinDivert | دستور GhostSNI ‏(`ws-ts-ack-tlsalert`): ‏ClientHello مصنوعی ACK+RST ‏win0 + ‏TS/NOP + ‏close_notify |
| `off` | خیر | رله‌ی ساده‌ی TCP با failover هوشمند بین چند IP — روی هر سیستم‌عاملی کار می‌کند |

## وضعیت / Status

- ✅ هسته‌ی Rust (`snibypass-core`): کانفیگ سازگار با نسخه‌ی پایتون، TLS/SNI،
  استخر IP با health/cooldown، رله‌ی async، آپدیت IP از گیت‌هاب، AUTO-TEST،
  منطق mask/ghost به‌صورت توابع خالص تست‌پذیر، لایه‌ی WinDivert ویندوز (FFI).
- ✅ رابط خط فرمان (`snibypass-cli`) برای اثبات هسته: اجرا، `--update`،
  `--probe`، `--test DOMAIN`.
- ✅ رابط گرافیکی **Tauri** (فارسی راست‌چین) به هسته‌ی واقعی وصل است:
  شروع/توقف، انتخاب روش، داشبورد زنده (snapshot هر ثانیه + رویداد لاگ)،
  استخر IP (تست/به‌روزرسانی از گیت‌هاب/افزودن/حذف)، تنظیمات روی
  `config.json` واقعی و AUTO-TEST با دامنه‌ی دلخواه. خطاها به فارسی نشان
  داده می‌شوند (نیاز به ادمین، نبود WinDivert.dll، اشغال بودن پورت و…).
- ✅ CI ویندوز (`.github/workflows/rust-windows.yml` در ریشه‌ی ریپو؛ یک کپی هم
  در `rust/.github/workflows/` هست چون اپ گیت‌هاب اجازه‌ی نوشتن فایل workflow
  ندارد و فایل ریشه باید یک بار دستی از روی آن کپی ساخته شود): تست‌های
  هسته روی لینوکس و ویندوز، ساخت برنامه‌ی Tauri (نصب‌کننده‌ی NSIS/MSI +
  نسخه‌ی قابل‌حمل) و آپلود artifact. برای دانلود: تب **Actions** ریپو →
  اجرای «Rust (Windows GUI + tests)» → بخش **Artifacts** →
  `SNiBypass-windows-x64`.
- ✅ فورک گیت‌هاب: `rezashoaei/SNiBypass`، برنچ `rust-gui-rewrite` (این پروژه
  در پوشه‌ی `rust/` آن برنچ است؛ نسخه‌ی پایتون در ریشه دست‌نخورده مانده).
- ⚠️ روش‌های mask/ghost هنوز روی ویندوز تست اجرایی نشده‌اند؛ کد WinDivert
  فقط compile-check شده است. اولین اجرای واقعی روی ویندوز ممکن است نیاز به
  اصلاح داشته باشد.

## معماری / Architecture

```
crates/
  snibypass-core/   # GUI-agnostic engine — egui/Tauri/CLI all bind here
    src/
      engine.rs     # Engine facade: start/stop/snapshot/logs/update/auto-test
      config.rs     # config.json: defaults, aliases, clamps, atomic save
      tls.rs        # ClientHello parse, SNI rewrite, synthetic hello, TS/NOP
      ips.rs        # IP parsing/filtering, target pool, parallel probing
      packet.rs     # pure IPv4/TCP decoy packet builders (+ checksums)
      injector.rs   # DecoyEngine state machine + DecoyInjector trait
      injector_windows.rs  # WinDivert FFI (cfg(windows), DLL loaded dynamically)
      relay.rs      # tokio relay: staggered connect, failover, health loop
      updater.rs    # GitHub IP sync (txt/json/jsonl, blob->raw, verify, save)
      tester.rs     # AUTO-TEST: DoH + real TLS handshake + HTTP through relay
      log.rs        # log ring + broadcast stream for GUI log panes
  snibypass-cli/    # headless front-end (same Engine API as the GUI)
  snibypass-app/    # Tauri v2 GUI (Persian RTL frontend + Engine commands)
    frontend/       # vanilla HTML/CSS/JS, no npm build step
    src-tauri/      # commands/events wrapping Engine; UAC manifest; bundle
scripts/
  make-icons.py         # generate icon.png/.ico (binaries not committed)
  fetch-windivert.ps1   # official WinDivert package -> bundle resources
```

Front-ends bind to one type — `Engine` — and serialisable state
(`ServiceSnapshot`, `TargetRow`, `LogEntry`, `UpdateReport`, `TestResult`),
so egui (direct) and Tauri (commands/events) share identical shapes.

## بهینه‌سازی‌ها / Performance choices

- **Async relay (tokio, multi-thread)**: one task per connection instead of
  three OS threads; connection limit via semaphore.
- **Zero-allocation hot path**: fixed 64 KiB buffers reused per direction,
  atomic counters, no locks while pumping; `TCP_NODELAY` + keepalive 30s/10s.
- **Staggered connect (Happy-Eyeballs style)**: candidates are tried in pool
  order, but if the first hasn't connected within 250 ms the next attempt
  starts in parallel and the first success wins. A fast first target behaves
  exactly like the original sequential failover; a hung one no longer blocks
  for the full connect timeout. Only real failures get cooldown; cancelled
  losers aren't punished. (Benign side effect: in `ghost` mode a losing
  attempt may emit an extra out-of-window decoy.)
- **Parallel probing** with bounded concurrency (health checks + updater
  verification), fastest-first ordering, round-robin over the healthy head.
- **Parallel source fetching** in the updater; lean deps (`ureq` behind the
  default `http` feature, hand-rolled RNG, dynamic WinDivert loading).
- Release profile: `opt-level=3`, fat LTO, one codegen unit, stripped.

## ساخت / Build

```bash
# Linux/macOS (method=off + all logic/tests; the Tauri app needs webkit2gtk
# on Linux, so it is excluded here and built on Windows/CI instead)
cargo test --workspace --exclude snibypass-app
cargo build --release -p snibypass-cli   # target/release/snibypass
```

Windows GUI build (MSVC toolchain + Node for the Tauri CLI):

```powershell
python scripts/make-icons.py        # icon.png/.ico (not committed)
./scripts/fetch-windivert.ps1       # official WinDivert -> bundle resources
npm install --global "@tauri-apps/cli@^2"
cd crates/snibypass-app/src-tauri
tauri build                         # NSIS + MSI installers, WebView2 bootstrapper
```

Or just download the CI artifact (see Status above). The GUI requests
Administrator at launch (`requireAdministrator` manifest) because the
default `mask` method needs it for WinDivert; the trade-off is that `off`
mode prompts too — use the CLI for an unelevated `off` relay.

Cross-checking the Windows/WinDivert code from Linux (verified):
`cargo check -p snibypass-core --no-default-features --target x86_64-pc-windows-gnu`
(needs `rustup target add x86_64-pc-windows-gnu`; `--no-default-features`
skips the `ring` C code, and the WinDivert layer itself has no link-time
deps — the DLL is loaded dynamically). A full Windows build with default
features needs MSVC (recommended) or mingw-w64 for `ring`.

## اجرا / Run

```bash
cp config.example.json config.json   # edit targets / fake SNIs / sources
./target/release/snibypass --method off          # no admin needed
./target/release/snibypass --update              # refresh IPs from GitHub
./target/release/snibypass --probe               # latency/health table
./target/release/snibypass --test www.google.com # AUTO-TEST mask/ghost/off
# Windows, as Administrator, WinDivert files beside the exe:
snibypass.exe --method mask
```

Then point your client at `127.0.0.1:40443` as in the original project.

GUI config location: a `config.json` next to the exe wins (portable mode,
like the Python original); otherwise the app uses
`%APPDATA%\ir.snibypass.app\config.json` and shows the path in Settings.

## نیازمندی‌های mask/ghost

- Windows + اجرای با دسترسی **Administrator** (UAC).
- فایل‌های `WinDivert.dll` و `WinDivert64.sys` کنار فایل اجرایی
  (از https://reqrypt.org/windivert.html — لایسنس LGPL-3.0).
- روش `off` هیچ‌کدام را نمی‌خواهد و روی لینوکس/مک هم کار می‌کند.
- نکته: این هسته روی لینوکس توسعه و تست شده؛ کد WinDivert فقط
  compile-check شده و تست اجرایی آن باید روی ویندوز انجام شود.

## تفاوت‌های شناخته‌شده با نسخه‌ی پایتون / Known divergences

- Non-ASCII fake SNIs are dropped instead of IDNA-encoded (pool is ASCII).
- `LAST_UPDATE` stamps are UTC (Python used local time); only affects the
  auto-update staleness check by the timezone offset.
- Staggered connect may emit an extra ghost decoy from a losing attempt
  (out-of-window, harmless) — see Performance.
- TLS test client uses rustls+ring (no post-quantum groups); certificate
  verification is off, exactly like the original AUTO-TEST.

## TODO

- [x] Tauri GUI (chosen over egui): Persian RTL, wired to the real Engine
- [ ] Runtime-test mask/ghost on Windows (WinDivert FFI) + fix fallout
- [x] GitHub fork (`rezashoaei/SNiBypass`, branch `rust-gui-rewrite`)
- [x] Windows CI packaging (NSIS/MSI + portable exe, WinDivert from the
      official package, UAC manifest, WebView2 bootstrapper)
- [ ] Tray icon / minimise-to-tray
- [ ] Benchmark vs Python original (connect latency, throughput, CPU)

## لایسنس / License

GPL-3.0-or-later, same as the original. See `LICENSE` and `NOTICE` for
attribution (original author @DevMado3ein; synthetic ClientHello template
adapted from patterniha/SNI-Spoofing; WinDivert LGPL-3.0).
