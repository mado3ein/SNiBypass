//! Windows WinDivert transport for the decoy injector.
//!
//! `WinDivert.dll` is loaded dynamically (no link-time dependency, no extra
//! crates), so the same binary still runs with `method = "off"` on machines
//! without the driver. For mask/ghost the user needs, next to the .exe:
//! `WinDivert.dll` + `WinDivert64.sys` (https://reqrypt.org/windivert.html,
//! LGPL-3.0) and Administrator rights — same requirements as the Python
//! original (pydivert). All WinDivert calls happen on one dedicated thread,
//! mirroring the original design.
//!
//! NOTE: this module is `cfg(windows)` only. It is compile-checked with
//! `cargo check --target x86_64-pc-windows-gnu` from Linux but cannot be
//! runtime-tested there; packet-building logic lives in `packet.rs` /
//! `injector.rs` and is unit-tested cross-platform.

#![cfg(windows)]

use crate::config::{Config, Method};
use crate::injector::{
    AliveFlag, AtomicStats, DecoyEngine, DecoyError, DecoyInjector, InjectorStats, ProcessOutcome,
};
use crate::slog;
use std::ffi::{c_void, CString};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type Handle = *mut c_void;
const INVALID_HANDLE: usize = usize::MAX; // INVALID_HANDLE_VALUE
const WINDIVERT_LAYER_NETWORK: i32 = 0;
const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;
/// WINDIVERT_ADDRESS is 80 bytes in WinDivert 2.x; over-allocate and pass
/// the buffer back verbatim on send (it carries IfIdx/outbound flags).
const ADDRESS_LEN: usize = 128;
const MAX_PACKET: usize = 65535;

type FnOpen = unsafe extern "system" fn(*const u8, i32, i16, u64) -> Handle;
type FnRecv = unsafe extern "system" fn(Handle, *mut u8, u32, *mut u32, *mut u8) -> i32;
type FnSend = unsafe extern "system" fn(Handle, *const u8, u32, *mut u32, *const u8) -> i32;
type FnClose = unsafe extern "system" fn(Handle) -> i32;
type FnShutdown = unsafe extern "system" fn(Handle, i32) -> i32;

extern "system" {
    fn LoadLibraryA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
}

struct WinDivertApi {
    open: FnOpen,
    recv: FnRecv,
    send: FnSend,
    close: FnClose,
    shutdown: Option<FnShutdown>,
}

// Function pointers into a loaded DLL; safe to share between our threads.
unsafe impl Send for WinDivertApi {}
unsafe impl Sync for WinDivertApi {}

fn load_api() -> Result<WinDivertApi, DecoyError> {
    unsafe {
        let dll = CString::new("WinDivert.dll").unwrap();
        let module = LoadLibraryA(dll.as_ptr() as *const u8);
        if module.is_null() {
            return Err(DecoyError(
                "WinDivert.dll not found - put WinDivert.dll and WinDivert64.sys next to the \
                 program (https://reqrypt.org/windivert.html), or choose method 'off'"
                    .to_string(),
            ));
        }
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let cname = CString::new($name).unwrap();
                let ptr = GetProcAddress(module, cname.as_ptr() as *const u8);
                if ptr.is_null() {
                    return Err(DecoyError(format!("WinDivert.dll is missing {}", $name)));
                }
                std::mem::transmute::<*mut c_void, $ty>(ptr)
            }};
        }
        let shutdown_ptr = {
            let cname = CString::new("WinDivertShutdown").unwrap();
            GetProcAddress(module, cname.as_ptr() as *const u8)
        };
        Ok(WinDivertApi {
            open: sym!("WinDivertOpen", FnOpen),
            recv: sym!("WinDivertRecv", FnRecv),
            send: sym!("WinDivertSend", FnSend),
            close: sym!("WinDivertClose", FnClose),
            shutdown: if shutdown_ptr.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, FnShutdown>(shutdown_ptr))
            },
        })
    }
}

pub struct WinDivertInjector {
    method: Method,
    targets: Vec<(Ipv4Addr, u16)>,
    engine: Arc<Mutex<DecoyEngine>>,
    stats: Arc<AtomicStats>,
    alive: AliveFlag,
    handle: Arc<AtomicUsize>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl WinDivertInjector {
    pub fn new(cfg: &Config, targets: Vec<(Ipv4Addr, u16)>) -> Self {
        Self {
            method: cfg.method,
            targets,
            engine: Arc::new(Mutex::new(DecoyEngine::new(cfg))),
            stats: Arc::new(AtomicStats::default()),
            alive: Arc::new(AtomicBool::new(false)),
            handle: Arc::new(AtomicUsize::new(INVALID_HANDLE)),
            thread: Mutex::new(None),
        }
    }

    fn filter(&self) -> Result<CString, DecoyError> {
        if self.targets.is_empty() {
            return Err(DecoyError(
                "no target endpoints configured for the injector".into(),
            ));
        }
        let clauses: Vec<String> = self
            .targets
            .iter()
            .map(|(ip, port)| format!("(ip.DstAddr == {ip} and tcp.DstPort == {port})"))
            .collect();
        CString::new(format!("outbound and tcp and ({})", clauses.join(" or ")))
            .map_err(|e| DecoyError(e.to_string()))
    }
}

impl DecoyInjector for WinDivertInjector {
    fn start(&self) -> Result<(), DecoyError> {
        if self.method == Method::Off || self.alive.load(Ordering::SeqCst) {
            return Ok(());
        }
        let api = Arc::new(load_api()?);
        let filter = self.filter()?;
        let handle =
            unsafe { (api.open)(filter.as_ptr() as *const u8, WINDIVERT_LAYER_NETWORK, 0, 0) };
        if handle as usize == INVALID_HANDLE || handle.is_null() {
            let code = unsafe { GetLastError() };
            return Err(match code {
                5 => DecoyError(
                    "WinDivert needs Administrator rights - run the program as Administrator \
                     (accept UAC) or choose method 'off'"
                        .into(),
                ),
                2 | 3 => DecoyError(
                    "WinDivert driver file not found - put WinDivert64.sys next to WinDivert.dll, \
                     or choose method 'off'"
                        .into(),
                ),
                577 => DecoyError(
                    "Windows blocked the WinDivert driver (signature check); \
                     or choose method 'off'"
                        .into(),
                ),
                _ => DecoyError(format!("cannot open WinDivert (Windows error {code})")),
            });
        }
        self.handle.store(handle as usize, Ordering::SeqCst);
        self.alive.store(true, Ordering::SeqCst);

        let (engine, stats, alive, handle_slot) = (
            self.engine.clone(),
            self.stats.clone(),
            self.alive.clone(),
            self.handle.clone(),
        );
        let handle_value = handle as usize;
        let thread = std::thread::Builder::new()
            .name("snibypass-windivert".into())
            .spawn(move || {
                run_loop(&api, handle_value as Handle, &engine, &stats, &alive);
                alive.store(false, Ordering::SeqCst);
                handle_slot.store(INVALID_HANDLE, Ordering::SeqCst);
            })
            .map_err(|e| DecoyError(format!("cannot spawn WinDivert thread: {e}")))?;
        *self.thread.lock().unwrap() = Some(thread);
        slog!(
            "info",
            "injector armed: method={} targets={}",
            self.method,
            self.targets.len()
        );
        Ok(())
    }

    fn stop(&self) {
        let handle = self.handle.swap(INVALID_HANDLE, Ordering::SeqCst);
        if handle != INVALID_HANDLE {
            // Unblock the recv loop; the loop thread closes nothing itself.
            if let Ok(api) = load_api() {
                unsafe {
                    if let Some(shutdown) = api.shutdown {
                        shutdown(handle as Handle, WINDIVERT_SHUTDOWN_BOTH);
                    }
                    (api.close)(handle as Handle);
                }
            }
        }
        if let Some(thread) = self.thread.lock().unwrap().take() {
            let _ = thread.join();
        }
        self.alive.store(false, Ordering::SeqCst);
        self.engine.lock().unwrap().clear();
    }

    fn enabled(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn register(&self, local_port: u16, dst: Ipv4Addr, dst_port: u16) -> bool {
        if !self.enabled() {
            return false;
        }
        self.engine
            .lock()
            .unwrap()
            .register(local_port, dst, dst_port);
        true
    }

    fn unregister(&self, local_port: u16) {
        self.engine.lock().unwrap().unregister(local_port);
    }

    fn stats(&self) -> InjectorStats {
        let mut snapshot = self.stats.snapshot();
        let engine = self.engine.lock().unwrap();
        snapshot.decoys += engine.stats.decoys;
        snapshot.alerts += engine.stats.alerts;
        snapshot.errors += engine.stats.errors;
        snapshot
    }
}

fn run_loop(
    api: &WinDivertApi,
    handle: Handle,
    engine: &Mutex<DecoyEngine>,
    stats: &AtomicStats,
    alive: &AtomicBool,
) {
    let mut packet = vec![0u8; MAX_PACKET];
    let mut address = [0u8; ADDRESS_LEN];
    while alive.load(Ordering::SeqCst) {
        let mut recv_len: u32 = 0;
        let ok = unsafe {
            (api.recv)(
                handle,
                packet.as_mut_ptr(),
                MAX_PACKET as u32,
                &mut recv_len,
                address.as_mut_ptr(),
            )
        };
        if ok == 0 {
            if alive.load(Ordering::SeqCst) {
                slog!("warn", "WinDivert recv failed; injector stopped");
            }
            break;
        }
        let len = (recv_len as usize).min(MAX_PACKET);
        let original = packet[..len].to_vec();
        let address_copy = address;
        let mut send_failed = false;
        let outcome = {
            let mut engine = engine.lock().unwrap();
            let mut sender = |bytes: &[u8]| {
                let mut sent: u32 = 0;
                let rc = unsafe {
                    (api.send)(
                        handle,
                        bytes.as_ptr(),
                        bytes.len() as u32,
                        &mut sent,
                        address_copy.as_ptr(),
                    )
                };
                if rc == 0 {
                    send_failed = true;
                }
            };
            engine.process(&original, &mut sender)
        };
        if send_failed {
            stats.errors.fetch_add(1, Ordering::Relaxed);
        }
        if outcome == ProcessOutcome::PassOriginal {
            let mut sent: u32 = 0;
            let rc = unsafe {
                (api.send)(
                    handle,
                    original.as_ptr(),
                    len as u32,
                    &mut sent,
                    address.as_ptr(),
                )
            };
            if rc == 0 && alive.load(Ordering::SeqCst) {
                slog!("warn", "WinDivert send failed; injector stopped");
                break;
            }
        }
    }
}
