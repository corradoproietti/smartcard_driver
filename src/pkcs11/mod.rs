//! Modulo PKCS#11 Cryptoki: implementazione esportata C-ABI conforme a OASIS Cryptoki v2.40.
#![allow(non_snake_case)]

pub mod objects;
pub mod pin_prompt;
pub mod session;
pub mod types;

use std::ffi::{c_uchar, c_ulong, c_void, CString};
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};
use log::{info, warn};

use self::objects::ObjectStore;
use self::session::{instantiate_driver, SessionManager};
use self::types::*;
use crate::card::{detect_card_model, PinType};
use crate::crypto::asn1::ParsedCertificate;
use crate::pcsc::{
    cancel_context_handle, CardConnection, PcscContext, PcscError, ScardReaderState, MAX_ATR_SIZE,
    SCARD_E_TIMEOUT, SCARD_INFINITE, SCARD_PNP_NOTIFICATION, SCARD_STATE_CHANGED,
    SCARD_STATE_PRESENT, SCARD_STATE_UNAWARE,
};

/// Finestra massima di attesa per la ri-enumerazione USB del lettore smart card dopo standby S3.
const PCSC_RESUME_WAIT: Duration = Duration::from_millis(1800);
const PCSC_RETRY_INTERVAL: Duration = Duration::from_millis(150);

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReaderStateEntry {
    name: String,
    present: bool,
    atr: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SlotSnapshot {
    entries: Vec<ReaderStateEntry>,
}

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static SESSION_MGR: LazyLock<SessionManager> = LazyLock::new(SessionManager::new);
static OBJECT_STORE: LazyLock<RwLock<ObjectStore>> = LazyLock::new(|| RwLock::new(ObjectStore::new()));
static TOKEN_SERIAL: LazyLock<RwLock<String>> = LazyLock::new(|| RwLock::new(String::from("ATE-CNS")));
static TOKEN_MODEL: LazyLock<RwLock<String>> = LazyLock::new(|| RwLock::new(String::from("ATe (OBC)")));
static READER_NAME: LazyLock<RwLock<String>> = LazyLock::new(|| RwLock::new(String::from("Smart Card Reader Slot 0")));
static LAST_PRESENT_CHECK: LazyLock<Mutex<Option<Instant>>> = LazyLock::new(|| Mutex::new(None));
static LAST_SLOT_SNAPSHOT: LazyLock<Mutex<Option<SlotSnapshot>>> = LazyLock::new(|| Mutex::new(None));
static ACTIVE_WAIT_CTX: LazyLock<Mutex<c_ulong>> = LazyLock::new(|| Mutex::new(0));

struct WaitCtxGuard;

impl WaitCtxGuard {
    fn arm(handle: c_ulong) -> Self {
        if let Ok(mut guard) = ACTIVE_WAIT_CTX.lock() {
            *guard = handle;
        }
        Self
    }
}

impl Drop for WaitCtxGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = ACTIVE_WAIT_CTX.lock() {
            *guard = 0;
        }
    }
}

fn cancel_active_slot_wait() {
    if let Ok(guard) = ACTIVE_WAIT_CTX.lock() {
        if *guard != 0 {
            let _ = cancel_context_handle(*guard);
        }
    }
}

fn collect_slot_snapshot(ctx: &PcscContext) -> (SlotSnapshot, Vec<c_ulong>) {
    let readers = ctx.list_readers().unwrap_or_default();
    if readers.is_empty() {
        return (SlotSnapshot { entries: Vec::new() }, Vec::new());
    }

    let mut valid_names = Vec::with_capacity(readers.len());
    let mut c_names = Vec::with_capacity(readers.len());
    for name in readers {
        if let Ok(c_name) = CString::new(name.as_str()) {
            valid_names.push(name);
            c_names.push(c_name);
        }
    }

    let mut states: Vec<ScardReaderState> = c_names
        .iter()
        .map(|c_name| ScardReaderState {
            sz_reader: c_name.as_ptr(),
            dw_current_state: SCARD_STATE_UNAWARE,
            ..Default::default()
        })
        .collect();

    let _ = ctx.get_status_change(0, &mut states);

    let mut entries = Vec::with_capacity(states.len());
    let mut raw_states = Vec::with_capacity(states.len());
    for (name, st) in valid_names.into_iter().zip(states.iter()) {
        let present = (st.dw_event_state & SCARD_STATE_PRESENT) != 0;
        let atr_len = if present {
            (st.cb_atr as usize).min(MAX_ATR_SIZE)
        } else {
            0
        };
        entries.push(ReaderStateEntry {
            name,
            present,
            atr: st.rgb_atr[..atr_len].to_vec(),
        });
        raw_states.push(st.dw_event_state & !SCARD_STATE_CHANGED);
    }

    (SlotSnapshot { entries }, raw_states)
}

fn invalidate_cached_token_state() {
    if let Ok(mut guard) = LAST_PRESENT_CHECK.lock() {
        *guard = None;
    }
    SESSION_MGR.clear_token_login();
    if let Ok(mut store) = OBJECT_STORE.write() {
        store.clear();
    }
    if let Ok(mut s) = TOKEN_SERIAL.write() {
        *s = String::from("ATE-CNS");
    }
}

fn refresh_slot_snapshot_baseline() {
    if let Ok(ctx) = PcscContext::establish() {
        let (snap, _) = collect_slot_snapshot(&ctx);
        if let Ok(mut guard) = LAST_SLOT_SNAPSHOT.lock() {
            *guard = Some(snap);
        }
    } else if let Ok(mut guard) = LAST_SLOT_SNAPSHOT.lock() {
        *guard = None;
    }
}

/// Tenta di connettersi al primo lettore PC/SC disponibile, ritentando solo su errori transitori
/// del lettore (es. `SCARD_E_UNKNOWN_READER` / `SCARD_E_NO_READERS_AVAILABLE` al rientro da S3).
/// Se il lettore è presente ma vuoto (`SCARD_E_NO_SMARTCARD`), esce immediatamente senza attendere.
fn connect_first_reader(
    max_wait: Duration,
    retry_on_no_readers: bool,
) -> Result<(PcscContext, String, CardConnection), PcscError> {
    let deadline = Instant::now() + max_wait;
    let mut allow_no_readers_retry = retry_on_no_readers;

    loop {
        let ctx = match PcscContext::establish() {
            Ok(c) => c,
            Err(e)
                if allow_no_readers_retry
                    && e.is_transient_reader_error()
                    && Instant::now() < deadline =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(PCSC_RETRY_INTERVAL.min(remaining));
                continue;
            }
            Err(e) => return Err(e),
        };

        let readers = match ctx.list_readers() {
            Ok(r) if !r.is_empty() => r,
            Ok(_) => {
                if allow_no_readers_retry && Instant::now() < deadline {
                    drop(ctx);
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(PCSC_RETRY_INTERVAL.min(remaining));
                    continue;
                }
                return Err(PcscError::NoReadersFound);
            }
            Err(e)
                if allow_no_readers_retry
                    && e.is_transient_reader_error()
                    && Instant::now() < deadline =>
            {
                drop(ctx);
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(PCSC_RETRY_INTERVAL.min(remaining));
                continue;
            }
            Err(e) => return Err(e),
        };

        let reader_name = readers[0].clone();
        if let Ok(mut rn) = READER_NAME.write() {
            *rn = reader_name.clone();
        }

        match ctx.connect(&reader_name) {
            Ok(conn) => return Ok((ctx, reader_name, conn)),
            Err(e) if e.is_transient_reader_error() && Instant::now() < deadline => {
                // Il lettore risultava in lista ma è stato rimosso/resettato durante SCardConnect:
                // abilita il retry anche su assenza temporanea dei lettori fino al completamento del resume USB.
                warn!(
                    "Lettore '{}' temporaneamente non disponibile ({}); attendo ri-enumerazione USB...",
                    reader_name, e
                );
                allow_no_readers_retry = true;
                drop(ctx);
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(PCSC_RETRY_INTERVAL.min(remaining));
            }
            Err(e) => return Err(e),
        }
    }
}

fn init_token_objects_internal(retry_on_no_readers: bool) {
    let (_pcsc_ctx, reader_name, conn) = match connect_first_reader(PCSC_RESUME_WAIT, retry_on_no_readers) {
        Ok(res) => res,
        Err(e) if e.is_no_card_error() => {
            info!("Lettore smart card pronto ma nessuna carta inserita al momento dell'inizializzazione");
            return;
        }
        Err(e) => {
            warn!("Impossibile inizializzare il token PC/SC: {}", e);
            return;
        }
    };
    let _ = reader_name;

    let atr = conn.get_atr().unwrap_or_default();
    let atr_hex = atr.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
    let model = detect_card_model(&atr);
    if let Ok(mut tm) = TOKEN_MODEL.write() {
        *tm = model.pkcs11_model().to_string();
    }

    let driver = instantiate_driver(model);

    if let Ok(serial) = driver.read_serial(&conn) {
        if !serial.is_empty() {
            info!("Smart card rilevata con seriale: {}", serial);
            if let Ok(mut s) = TOKEN_SERIAL.write() {
                *s = serial;
            }
        }
    }

    let pd_res = driver.read_personal_data(&conn);
    let pd_extra_res = driver.read_personal_data_extra(&conn);
    let pd_var_res = driver.read_personal_data_var(&conn);

    let pdata_summary = if let Ok(ref pd) = pd_res {
        Some(format!("{} {}", pd.cognome, pd.nome))
    } else {
        None
    };

    // Lettura certificato Firma Qualificata (EF 20 02)
    let parsed_firma = match driver.read_certificate(&conn, PinType::SignaturePin) {
        Ok(raw) => {
            info!("Certificato Firma Qualificata letto con successo ({} byte)", raw.len());
            ParsedCertificate::parse(&raw).ok()
        }
        Err(e) => {
            warn!("Impossibile leggere certificato Firma Qualificata: {}", e);
            None
        }
    };

    // Lettura certificato CNS0 (EF 20 03)
    let parsed_cns = match driver.read_certificate(&conn, PinType::CardPin) {
        Ok(raw) => {
            info!("Certificato CNS0 letto con successo ({} byte)", raw.len());
            ParsedCertificate::parse(&raw).ok()
        }
        Err(e) => {
            warn!("Impossibile leggere certificato CNS0: {}", e);
            None
        }
    };

    if let Ok(mut store) = OBJECT_STORE.write() {
        store.populate_from_certificates(parsed_firma.as_ref(), parsed_cns.as_ref(), pdata_summary);
        if !atr_hex.is_empty() {
            store.insert_data_object(8, "ATR_HEX", atr_hex.into_bytes());
        }
        if let Ok(pd) = pd_res {
            store.insert_data_object(9, "EF_DATI_PERSONALI", pd.to_bytes());
        }
        if let Ok(pe) = pd_extra_res {
            store.insert_data_object(10, "EF_DATI_AGGIUNTIVI", pe.to_bytes());
        }
        if let Ok(pv) = pd_var_res {
            store.insert_data_object(11, "EF_DATI_VARIABILI", pv.to_bytes());
        }
        info!("Oggetti crittografici e anagrafici PKCS#11 inizializzati nel token virtuale.");
    }
    if let Ok(mut guard) = LAST_PRESENT_CHECK.lock() {
        *guard = Some(Instant::now());
    }
}

fn init_token_objects() {
    init_token_objects_internal(false);
}

pub fn has_reader_connected() -> bool {
    let pcsc_ctx = match PcscContext::establish() {
        Ok(c) => c,
        Err(_) => return false,
    };
    match pcsc_ctx.list_readers() {
        Ok(r) if !r.is_empty() => {
            if let Ok(mut rn) = READER_NAME.write() {
                *rn = r[0].clone();
            }
            true
        }
        _ => false,
    }
}

pub fn is_token_present() -> bool {
    let already_loaded = OBJECT_STORE.read().map(|s| !s.is_empty()).unwrap_or(false)
        && TOKEN_SERIAL
            .read()
            .map(|s| !s.is_empty() && s.as_str() != "ATE-CNS")
            .unwrap_or(false);

    if already_loaded {
        if let Ok(guard) = LAST_PRESENT_CHECK.lock() {
            if let Some(last) = *guard {
                if last.elapsed() < Duration::from_millis(1500) {
                    return true;
                }
            }
        }
    }

    if let Ok((_pcsc_ctx, _reader_name, conn)) = connect_first_reader(PCSC_RESUME_WAIT, false) {
        if let Ok(atr) = conn.get_atr() {
            let model = detect_card_model(&atr);
            if let Ok(mut tm) = TOKEN_MODEL.write() {
                *tm = model.pkcs11_model().to_string();
            }
            if !already_loaded {
                let driver = instantiate_driver(model);
                if let Ok(serial) = driver.read_serial(&conn) {
                    if !serial.is_empty() {
                        let prev_serial = TOKEN_SERIAL.read().map(|s| s.clone()).unwrap_or_default();
                        if prev_serial != serial {
                            if let Ok(mut s) = TOKEN_SERIAL.write() {
                                *s = serial;
                            }
                            if let Ok(mut store) = OBJECT_STORE.write() {
                                store.clear();
                            }
                        }
                    }
                }
            }
        }
        if let Ok(mut guard) = LAST_PRESENT_CHECK.lock() {
            *guard = Some(Instant::now());
        }
        true
    } else {
        if let Ok(mut guard) = LAST_PRESENT_CHECK.lock() {
            *guard = None;
        }
        false
    }
}

pub fn ensure_token_state() -> bool {
    let present = is_token_present();
    if present {
        let is_empty = OBJECT_STORE.read().map(|s| s.is_empty()).unwrap_or(true);
        if is_empty {
            init_token_objects();
            if let Ok(mut guard) = LAST_PRESENT_CHECK.lock() {
                *guard = Some(Instant::now());
            }
        }
    } else {
        SESSION_MGR.clear_token_login();
        if let Ok(mut store) = OBJECT_STORE.write() {
            store.clear();
        }
        if let Ok(mut s) = TOKEN_SERIAL.write() {
            *s = String::from("ATE-CNS");
        }
    }
    present
}

// ============================================================================
// Esportazione funzioni C-ABI PKCS#11 v2.40
// ============================================================================

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Initialize(_pInitArgs: *mut c_void) -> CK_RV {
    let _ = env_logger::try_init();
    info!("C_Initialize invocato");

    if INITIALIZED.swap(true, Ordering::SeqCst) {
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }

    init_token_objects_internal(true);
    refresh_slot_snapshot_baseline();
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Finalize(_pReserved: *mut c_void) -> CK_RV {
    info!("C_Finalize invocato");
    if !INITIALIZED.swap(false, Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    cancel_active_slot_wait();
    SESSION_MGR.close_all_sessions(0);
    if let Ok(mut guard) = LAST_SLOT_SNAPSHOT.lock() {
        *guard = None;
    }
    invalidate_cached_token_state();
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInfo(pInfo: *mut CK_INFO) -> CK_RV {
    if pInfo.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

    let info = unsafe { &mut *pInfo };
    info.cryptoki_version = CK_VERSION { major: 2, minor: 40 };
    pad_string(&mut info.manufacturer_id, "ATe SmartCard / Rust Driver");
    info.flags = 0;
    pad_string(&mut info.library_description, "ATe PKCS#11 Module (ATe/CNS)");
    info.library_version = CK_VERSION { major: 1, minor: 0 };
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotList(
    tokenPresent: c_uchar,
    pSlotList: *mut CK_SLOT_ID,
    pulCount: *mut c_ulong,
) -> CK_RV {
    if pulCount.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

    let has_token = ensure_token_state();
    let count: c_ulong = if tokenPresent != 0 {
        if has_token { 1 } else { 0 }
    } else if has_token || has_reader_connected() {
        1
    } else {
        0
    };

    if pSlotList.is_null() {
        unsafe {
            *pulCount = count;
        }
        return CKR_OK;
    }

    unsafe {
        if *pulCount < count {
            *pulCount = count;
            return CKR_BUFFER_TOO_SMALL;
        }
        if count > 0 {
            *pSlotList = 0;
        }
        *pulCount = count;
    }
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotInfo(slotID: CK_SLOT_ID, pInfo: *mut CK_SLOT_INFO) -> CK_RV {
    if pInfo.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slotID != 0 {
        return CKR_SLOT_ID_INVALID;
    }

    let has_token = ensure_token_state();
    let reader_desc = READER_NAME.read().map(|r| r.clone()).unwrap_or_else(|_| "Smart Card Reader Slot 0".into());
    let info = unsafe { &mut *pInfo };
    pad_string(&mut info.slot_description, &reader_desc);
    pad_string(&mut info.manufacturer_id, "PC/SC Lite");
    info.flags = CKF_REMOVABLE_DEVICE | CKF_HW_SLOT;
    if has_token {
        info.flags |= CKF_TOKEN_PRESENT;
    }
    info.hardware_version = CK_VERSION { major: 1, minor: 0 };
    info.firmware_version = CK_VERSION { major: 1, minor: 0 };
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetTokenInfo(slotID: CK_SLOT_ID, pInfo: *mut CK_TOKEN_INFO) -> CK_RV {
    if pInfo.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slotID != 0 {
        return CKR_SLOT_ID_INVALID;
    }

    if !ensure_token_state() {
        return CKR_TOKEN_NOT_PRESENT;
    }

    let serial = TOKEN_SERIAL.read().map(|s| s.clone()).unwrap_or_else(|_| "ATE".into());
    let model = TOKEN_MODEL.read().map(|m| m.clone()).unwrap_or_else(|_| "ATe (OBC)".into());
    let info = unsafe { &mut *pInfo };
    pad_string(&mut info.label, &serial);
    pad_string(&mut info.manufacturer_id, "IPZS / ATe SmartCard");
    pad_string(&mut info.model, &model);
    pad_string(&mut info.serial_number, &serial);
    info.flags = CKF_RNG | CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED;
    info.max_session_count = 16;
    info.session_count = 1;
    info.max_rw_session_count = 16;
    info.rw_session_count = 1;
    info.max_pin_len = 8;
    info.min_pin_len = 5;
    info.total_public_memory = !0;
    info.free_public_memory = !0;
    info.total_private_memory = !0;
    info.free_private_memory = !0;
    info.hardware_version = CK_VERSION { major: 9, minor: 0 };
    info.firmware_version = CK_VERSION { major: 1, minor: 0 };
    pad_string(&mut info.utc_time, "2026101100000000");
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_WaitForSlotEvent(flags: CK_FLAGS, pSlot: *mut CK_SLOT_ID, pReserved: *mut c_void) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if pSlot.is_null() || !pReserved.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if flags != 0 && flags != CKF_DONT_BLOCK {
        return CKR_ARGUMENTS_BAD;
    }

    let ctx = match PcscContext::establish() {
        Ok(c) => c,
        Err(_) => return CKR_FUNCTION_FAILED,
    };

    let (mut current_snap, mut current_raw_states) = collect_slot_snapshot(&ctx);
    let baseline = {
        let mut guard = match LAST_SLOT_SNAPSHOT.lock() {
            Ok(g) => g,
            Err(_) => return CKR_FUNCTION_FAILED,
        };
        match guard.as_ref() {
            Some(prev) if *prev != current_snap => {
                *guard = Some(current_snap);
                drop(guard);
                invalidate_cached_token_state();
                unsafe {
                    *pSlot = 0;
                }
                return CKR_OK;
            }
            Some(prev) => prev.clone(),
            None => {
                *guard = Some(current_snap.clone());
                current_snap.clone()
            }
        }
    };

    if (flags & CKF_DONT_BLOCK) != 0 {
        return CKR_NO_EVENT;
    }

    // Assicura che _wait_guard venga distrutto (azzerando ACTIVE_WAIT_CTX) prima del drop di ctx
    let _wait_guard = WaitCtxGuard::arm(ctx.raw_handle());
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

    let pnp_cstr = CString::new(SCARD_PNP_NOTIFICATION).expect("Costante PnP valida");
    let mut pnp_known_state = SCARD_STATE_UNAWARE;
    let mut pnp_probe = [ScardReaderState {
        sz_reader: pnp_cstr.as_ptr(),
        dw_current_state: SCARD_STATE_UNAWARE,
        ..Default::default()
    }];
    if ctx.get_status_change(0, &mut pnp_probe).is_ok() {
        pnp_known_state = pnp_probe[0].dw_event_state & !SCARD_STATE_CHANGED;
    }

    let mut unchanged_wakeups: u32 = 0;
    loop {
        if !INITIALIZED.load(Ordering::SeqCst) {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }

        let reader_cstrs: Vec<CString> = current_snap
            .entries
            .iter()
            .filter_map(|e| CString::new(e.name.as_str()).ok())
            .collect();

        let mut watch_states = Vec::with_capacity(1 + reader_cstrs.len());
        watch_states.push(ScardReaderState {
            sz_reader: pnp_cstr.as_ptr(),
            dw_current_state: pnp_known_state,
            ..Default::default()
        });
        for (c_name, &raw_st) in reader_cstrs.iter().zip(current_raw_states.iter()) {
            watch_states.push(ScardReaderState {
                sz_reader: c_name.as_ptr(),
                dw_current_state: raw_st,
                ..Default::default()
            });
        }

        match ctx.get_status_change(SCARD_INFINITE, &mut watch_states) {
            Ok(()) => {
                pnp_known_state = watch_states[0].dw_event_state & !SCARD_STATE_CHANGED;
                if !INITIALIZED.load(Ordering::SeqCst) {
                    return CKR_CRYPTOKI_NOT_INITIALIZED;
                }
                let (next_snap, next_raw) = collect_slot_snapshot(&ctx);
                if next_snap != baseline {
                    if let Ok(mut guard) = LAST_SLOT_SNAPSHOT.lock() {
                        *guard = Some(next_snap);
                    }
                    invalidate_cached_token_state();
                    unsafe {
                        *pSlot = 0;
                    }
                    return CKR_OK;
                }
                current_snap = next_snap;
                current_raw_states = next_raw;
                unchanged_wakeups = unchanged_wakeups.saturating_add(1);
                if unchanged_wakeups > 3 {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            Err(SCARD_E_TIMEOUT) => {
                unchanged_wakeups = 0;
                if !INITIALIZED.load(Ordering::SeqCst) {
                    return CKR_CRYPTOKI_NOT_INITIALIZED;
                }
            }
            Err(_) => {
                return if !INITIALIZED.load(Ordering::SeqCst) {
                    CKR_CRYPTOKI_NOT_INITIALIZED
                } else {
                    CKR_FUNCTION_FAILED
                };
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetMechanismList(
    slotID: CK_SLOT_ID,
    pMechanismList: *mut CK_MECHANISM_TYPE,
    pulCount: *mut c_ulong,
) -> CK_RV {
    if pulCount.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slotID != 0 {
        return CKR_SLOT_ID_INVALID;
    }

    let mechs = [
        CKM_RSA_PKCS,
        CKM_RSA_X_509,
        CKM_SHA1_RSA_PKCS,
        CKM_SHA256_RSA_PKCS,
        CKM_SHA384_RSA_PKCS,
        CKM_SHA512_RSA_PKCS,
        CKM_RSA_PKCS_PSS,
        CKM_SHA1_RSA_PKCS_PSS,
        CKM_SHA256_RSA_PKCS_PSS,
        CKM_SHA384_RSA_PKCS_PSS,
        CKM_SHA512_RSA_PKCS_PSS,
        CKM_SHA_1,
        CKM_SHA256,
        CKM_SHA384,
        CKM_SHA512,
    ];

    let count = mechs.len() as c_ulong;
    if pMechanismList.is_null() {
        unsafe {
            *pulCount = count;
        }
        return CKR_OK;
    }

    unsafe {
        if *pulCount < count {
            *pulCount = count;
            return CKR_BUFFER_TOO_SMALL;
        }
        for (i, m) in mechs.iter().enumerate() {
            *pMechanismList.add(i) = *m;
        }
        *pulCount = count;
    }
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetMechanismInfo(
    slotID: CK_SLOT_ID,
    type_: CK_MECHANISM_TYPE,
    pInfo: *mut c_void,
) -> CK_RV {
    if pInfo.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slotID != 0 {
        return CKR_SLOT_ID_INVALID;
    }

    let info = unsafe { &mut *(pInfo as *mut CK_MECHANISM_INFO) };

    match type_ {
        CKM_RSA_PKCS | CKM_RSA_X_509 => {
            info.ulMinKeySize = 1024;
            info.ulMaxKeySize = 2048;
            info.flags = CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_DECRYPT | CKF_ENCRYPT;
            CKR_OK
        }
        CKM_SHA1_RSA_PKCS
        | CKM_SHA256_RSA_PKCS
        | CKM_SHA384_RSA_PKCS
        | CKM_SHA512_RSA_PKCS
        | CKM_RSA_PKCS_PSS
        | CKM_SHA1_RSA_PKCS_PSS
        | CKM_SHA256_RSA_PKCS_PSS
        | CKM_SHA384_RSA_PKCS_PSS
        | CKM_SHA512_RSA_PKCS_PSS => {
            info.ulMinKeySize = 1024;
            info.ulMaxKeySize = 2048;
            info.flags = CKF_HW | CKF_SIGN | CKF_VERIFY;
            CKR_OK
        }
        CKM_SHA_1 | CKM_SHA256 | CKM_SHA384 | CKM_SHA512 => {
            info.ulMinKeySize = 0;
            info.ulMaxKeySize = 0;
            info.flags = CKF_DIGEST;
            CKR_OK
        }
        _ => CKR_MECHANISM_INVALID,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_InitToken(
    _slotID: CK_SLOT_ID,
    _pPin: *mut c_uchar,
    _ulPinLen: c_ulong,
    _pLabel: *mut c_uchar,
) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_InitPIN(hSession: CK_SESSION_HANDLE, pPin: *mut c_uchar, ulPinLen: c_ulong) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if pPin.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let pin_slice = unsafe { std::slice::from_raw_parts(pPin, ulPinLen as usize) };
    let pin_str = match std::str::from_utf8(pin_slice) {
        Ok(s) => s.trim(),
        Err(_) => return CKR_PIN_INVALID,
    };
    SESSION_MGR.init_pin(hSession, pin_str)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SetPIN(
    hSession: CK_SESSION_HANDLE,
    pOldPin: *mut c_uchar,
    ulOldLen: c_ulong,
    pNewPin: *mut c_uchar,
    ulNewLen: c_ulong,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if pOldPin.is_null() || pNewPin.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let old_slice = unsafe { std::slice::from_raw_parts(pOldPin, ulOldLen as usize) };
    let new_slice = unsafe { std::slice::from_raw_parts(pNewPin, ulNewLen as usize) };
    let old_str = match std::str::from_utf8(old_slice) {
        Ok(s) => s.trim(),
        Err(_) => return CKR_PIN_INVALID,
    };
    let new_str = match std::str::from_utf8(new_slice) {
        Ok(s) => s.trim(),
        Err(_) => return CKR_PIN_INVALID,
    };
    SESSION_MGR.set_pin(hSession, old_str, new_str)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_OpenSession(
    slotID: CK_SLOT_ID,
    flags: CK_FLAGS,
    _pApplication: *mut c_void,
    _notify: *mut c_void,
    phSession: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    if phSession.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slotID != 0 {
        return CKR_SLOT_ID_INVALID;
    }

    if !ensure_token_state() {
        return CKR_TOKEN_NOT_PRESENT;
    }

    match SESSION_MGR.open_session(slotID, flags) {
        Ok(h) => {
            unsafe {
                *phSession = h;
            }
            CKR_OK
        }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CloseSession(hSession: CK_SESSION_HANDLE) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    SESSION_MGR.close_session(hSession)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CloseAllSessions(slotID: CK_SLOT_ID) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    SESSION_MGR.close_all_sessions(slotID)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSessionInfo(hSession: CK_SESSION_HANDLE, pInfo: *mut CK_SESSION_INFO) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    SESSION_MGR.get_session_info(hSession, pInfo)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetOperationState(
    _hSession: CK_SESSION_HANDLE,
    _pOperationState: *mut c_uchar,
    _pulOperationStateLen: *mut c_ulong,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SetOperationState(
    _hSession: CK_SESSION_HANDLE,
    _pOperationState: *mut c_uchar,
    _ulOperationStateLen: c_ulong,
    _hEncryptionKey: CK_OBJECT_HANDLE,
    _hAuthenticationKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Login(
    hSession: CK_SESSION_HANDLE,
    userType: CK_USER_TYPE,
    pPin: *mut c_uchar,
    ulPinLen: c_ulong,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if pPin.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    let pin_slice = unsafe { std::slice::from_raw_parts(pPin, ulPinLen as usize) };
    let pin_str = match std::str::from_utf8(pin_slice) {
        Ok(s) => s.trim(),
        Err(_) => return CKR_PIN_INVALID,
    };

    SESSION_MGR.login(hSession, userType, pin_str)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Logout(hSession: CK_SESSION_HANDLE) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    SESSION_MGR.logout(hSession)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CreateObject(
    _hSession: CK_SESSION_HANDLE,
    _pTemplate: *mut CK_ATTRIBUTE,
    _ulCount: c_ulong,
    _phObject: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CopyObject(
    _hSession: CK_SESSION_HANDLE,
    _hObject: CK_OBJECT_HANDLE,
    _pTemplate: *mut CK_ATTRIBUTE,
    _ulCount: c_ulong,
    _phNewObject: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DestroyObject(_hSession: CK_SESSION_HANDLE, _hObject: CK_OBJECT_HANDLE) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetObjectSize(_hSession: CK_SESSION_HANDLE, _hObject: CK_OBJECT_HANDLE, pulSize: *mut c_ulong) -> CK_RV {
    if pulSize.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    unsafe {
        *pulSize = 2048;
    }
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetAttributeValue(
    _hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pTemplate: *mut CK_ATTRIBUTE,
    ulCount: c_ulong,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if pTemplate.is_null() && ulCount > 0 {
        return CKR_ARGUMENTS_BAD;
    }

    let tmpl_slice = if ulCount > 0 {
        unsafe { std::slice::from_raw_parts_mut(pTemplate, ulCount as usize) }
    } else {
        &mut []
    };

    let store = match OBJECT_STORE.read() {
        Ok(s) => s,
        Err(_) => return CKR_GENERAL_ERROR,
    };

    store.get_attribute_value(hObject, tmpl_slice)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SetAttributeValue(
    _hSession: CK_SESSION_HANDLE,
    _hObject: CK_OBJECT_HANDLE,
    _pTemplate: *mut CK_ATTRIBUTE,
    _ulCount: c_ulong,
) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjectsInit(
    hSession: CK_SESSION_HANDLE,
    pTemplate: *mut CK_ATTRIBUTE,
    ulCount: c_ulong,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

    let tmpl_slice = if !pTemplate.is_null() && ulCount > 0 {
        unsafe { std::slice::from_raw_parts(pTemplate, ulCount as usize) }
    } else {
        &[]
    };

    let store = match OBJECT_STORE.read() {
        Ok(s) => s,
        Err(_) => return CKR_GENERAL_ERROR,
    };

    SESSION_MGR.find_objects_init(hSession, tmpl_slice, &store)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjects(
    hSession: CK_SESSION_HANDLE,
    phObject: *mut CK_OBJECT_HANDLE,
    ulMaxObjectCount: c_ulong,
    pulObjectCount: *mut c_ulong,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    SESSION_MGR.find_objects(hSession, phObject, ulMaxObjectCount, pulObjectCount)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjectsFinal(hSession: CK_SESSION_HANDLE) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    SESSION_MGR.find_objects_final(hSession)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_EncryptInit(_hSession: CK_SESSION_HANDLE, _pMechanism: *mut CK_MECHANISM, _hKey: CK_OBJECT_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Encrypt(
    _hSession: CK_SESSION_HANDLE,
    _pData: *mut c_uchar,
    _ulDataLen: c_ulong,
    _pEncryptedData: *mut c_uchar,
    _pulEncryptedDataLen: *mut c_ulong,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_EncryptUpdate(
    _hSession: CK_SESSION_HANDLE,
    _pPart: *mut c_uchar,
    _ulPartLen: c_ulong,
    _pEncryptedPart: *mut c_uchar,
    _pulEncryptedPartLen: *mut c_ulong,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_EncryptFinal(
    _hSession: CK_SESSION_HANDLE,
    _pLastEncryptedPart: *mut c_uchar,
    _pulLastEncryptedPartLen: *mut c_ulong,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DecryptInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: *mut CK_MECHANISM,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    SESSION_MGR.sign_init(hSession, pMechanism, hKey)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Decrypt(
    hSession: CK_SESSION_HANDLE,
    pEncryptedData: *mut c_uchar,
    ulEncryptedDataLen: c_ulong,
    pData: *mut c_uchar,
    pulDataLen: *mut c_ulong,
) -> CK_RV {
    unsafe { C_Sign(hSession, pEncryptedData, ulEncryptedDataLen, pData, pulDataLen) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DecryptUpdate(
    _hSession: CK_SESSION_HANDLE,
    _pPart: *mut c_uchar,
    _ulPartLen: c_ulong,
    _pDecryptedPart: *mut c_uchar,
    _pulDecryptedPartLen: *mut c_ulong,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DecryptFinal(
    _hSession: CK_SESSION_HANDLE,
    _pLastPart: *mut c_uchar,
    _pulLastPartLen: *mut c_ulong,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DigestInit(_hSession: CK_SESSION_HANDLE, _pMechanism: *mut CK_MECHANISM) -> CK_RV {
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Digest(
    _hSession: CK_SESSION_HANDLE,
    pData: *mut c_uchar,
    ulDataLen: c_ulong,
    pDigest: *mut c_uchar,
    pulDigestLen: *mut c_ulong,
) -> CK_RV {
    if pulDigestLen.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if pDigest.is_null() {
        unsafe {
            *pulDigestLen = 32;
        }
        return CKR_OK;
    }
    if pData.is_null() && ulDataLen > 0 {
        return CKR_ARGUMENTS_BAD;
    }
    unsafe {
        if *pulDigestLen < 32 {
            *pulDigestLen = 32;
            return CKR_BUFFER_TOO_SMALL;
        }
        let data = if ulDataLen == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(pData, ulDataLen as usize)
        };
        let hash = crate::crypto::sha256(data);
        std::ptr::copy_nonoverlapping(hash.as_ptr(), pDigest, 32);
        *pulDigestLen = 32;
    }
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DigestUpdate(_hSession: CK_SESSION_HANDLE, _pPart: *mut c_uchar, _ulPartLen: c_ulong) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DigestKey(_hSession: CK_SESSION_HANDLE, _hKey: CK_OBJECT_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DigestFinal(_hSession: CK_SESSION_HANDLE, _pDigest: *mut c_uchar, _pulDigestLen: *mut c_ulong) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: *mut CK_MECHANISM,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    SESSION_MGR.sign_init(hSession, pMechanism, hKey)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Sign(
    hSession: CK_SESSION_HANDLE,
    pData: *mut c_uchar,
    ulDataLen: c_ulong,
    pSignature: *mut c_uchar,
    pulSignatureLen: *mut c_ulong,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if pData.is_null() && !pSignature.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    if !pSignature.is_null() && !pData.is_null() && ulDataLen > 0 {
        let slice = unsafe { std::slice::from_raw_parts(pData, ulDataLen as usize) };
        let res = SESSION_MGR.sign_update(hSession, slice);
        if res != CKR_OK {
            return res;
        }
    }

    SESSION_MGR.sign_final(hSession, pSignature, pulSignatureLen)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignUpdate(hSession: CK_SESSION_HANDLE, pPart: *mut c_uchar, ulPartLen: c_ulong) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if pPart.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let slice = unsafe { std::slice::from_raw_parts(pPart, ulPartLen as usize) };
    SESSION_MGR.sign_update(hSession, slice)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignFinal(
    hSession: CK_SESSION_HANDLE,
    pSignature: *mut c_uchar,
    pulSignatureLen: *mut c_ulong,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    SESSION_MGR.sign_final(hSession, pSignature, pulSignatureLen)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignRecoverInit(_hSession: CK_SESSION_HANDLE, _pMechanism: *mut CK_MECHANISM, _hKey: CK_OBJECT_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignRecover(
    _hSession: CK_SESSION_HANDLE,
    _pData: *mut c_uchar,
    _ulDataLen: c_ulong,
    _pSignature: *mut c_uchar,
    _pulSignatureLen: *mut c_ulong,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyInit(_hSession: CK_SESSION_HANDLE, _pMechanism: *mut CK_MECHANISM, _hKey: CK_OBJECT_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Verify(
    _hSession: CK_SESSION_HANDLE,
    _pData: *mut c_uchar,
    _ulDataLen: c_ulong,
    _pSignature: *mut c_uchar,
    _ulSignatureLen: c_ulong,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyUpdate(_hSession: CK_SESSION_HANDLE, _pPart: *mut c_uchar, _ulPartLen: c_ulong) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyFinal(_hSession: CK_SESSION_HANDLE, _pSignature: *mut c_uchar, _ulSignatureLen: c_ulong) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyRecoverInit(_hSession: CK_SESSION_HANDLE, _pMechanism: *mut CK_MECHANISM, _hKey: CK_OBJECT_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyRecover(
    _hSession: CK_SESSION_HANDLE,
    _pSignature: *mut c_uchar,
    _ulSignatureLen: c_ulong,
    _pData: *mut c_uchar,
    _pulDataLen: *mut c_ulong,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DigestEncryptUpdate(_hSession: CK_SESSION_HANDLE, _pPart: *mut c_uchar, _ulPartLen: c_ulong, _pEncryptedPart: *mut c_uchar, _pulEncryptedPartLen: *mut c_ulong) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DecryptDigestUpdate(_hSession: CK_SESSION_HANDLE, _pEncryptedPart: *mut c_uchar, _ulEncryptedPartLen: c_ulong, _pPart: *mut c_uchar, _pulPartLen: *mut c_ulong) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignEncryptUpdate(_hSession: CK_SESSION_HANDLE, _pPart: *mut c_uchar, _ulPartLen: c_ulong, _pEncryptedPart: *mut c_uchar, _pulEncryptedPartLen: *mut c_ulong) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DecryptVerifyUpdate(_hSession: CK_SESSION_HANDLE, _pEncryptedPart: *mut c_uchar, _ulEncryptedPartLen: c_ulong, _pPart: *mut c_uchar, _pulPartLen: *mut c_ulong) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GenerateKey(_hSession: CK_SESSION_HANDLE, _pMechanism: *mut CK_MECHANISM, _pTemplate: *mut CK_ATTRIBUTE, _ulCount: c_ulong, _phKey: *mut CK_OBJECT_HANDLE) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GenerateKeyPair(
    _hSession: CK_SESSION_HANDLE,
    _pMechanism: *mut CK_MECHANISM,
    _pPublicKeyTemplate: *mut CK_ATTRIBUTE,
    _ulPublicKeyAttributeCount: c_ulong,
    _pPrivateKeyTemplate: *mut CK_ATTRIBUTE,
    _ulPrivateKeyAttributeCount: c_ulong,
    _phPublicKey: *mut CK_OBJECT_HANDLE,
    _phPrivateKey: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_WrapKey(
    _hSession: CK_SESSION_HANDLE,
    _pMechanism: *mut CK_MECHANISM,
    _hWrappingKey: CK_OBJECT_HANDLE,
    _hKey: CK_OBJECT_HANDLE,
    _pWrappedKey: *mut c_uchar,
    _pulWrappedKeyLen: *mut c_ulong,
) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_UnwrapKey(
    _hSession: CK_SESSION_HANDLE,
    _pMechanism: *mut CK_MECHANISM,
    _hUnwrappingKey: CK_OBJECT_HANDLE,
    _pWrappedKey: *mut c_uchar,
    _ulWrappedKeyLen: c_ulong,
    _pTemplate: *mut CK_ATTRIBUTE,
    _ulAttributeCount: c_ulong,
    _phKey: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DeriveKey(
    _hSession: CK_SESSION_HANDLE,
    _pMechanism: *mut CK_MECHANISM,
    _hBaseKey: CK_OBJECT_HANDLE,
    _pTemplate: *mut CK_ATTRIBUTE,
    _ulAttributeCount: c_ulong,
    _phKey: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    CKR_ACTION_PROHIBITED
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SeedRandom(_hSession: CK_SESSION_HANDLE, _pSeed: *mut c_uchar, _ulSeedLen: c_ulong) -> CK_RV {
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GenerateRandom(_hSession: CK_SESSION_HANDLE, RandomData: *mut c_uchar, ulRandomLen: c_ulong) -> CK_RV {
    if ulRandomLen == 0 {
        return CKR_OK;
    }
    if RandomData.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if let Ok(mut f) = File::open("/dev/urandom") {
        let buf = unsafe { std::slice::from_raw_parts_mut(RandomData, ulRandomLen as usize) };
        if f.read_exact(buf).is_ok() {
            return CKR_OK;
        }
    }
    CKR_DEVICE_ERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionStatus(_hSession: CK_SESSION_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_PARALLEL
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CancelFunction(_hSession: CK_SESSION_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_PARALLEL
}

pub const CKR_FUNCTION_NOT_PARALLEL: CK_RV = 0x00000051;

static FUNCTION_LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION { major: 2, minor: 40 },
    C_Initialize,
    C_Finalize,
    C_GetInfo,
    C_GetFunctionList,
    C_GetSlotList,
    C_GetSlotInfo,
    C_GetTokenInfo,
    C_GetMechanismList,
    C_GetMechanismInfo,
    C_InitToken,
    C_InitPIN,
    C_SetPIN,
    C_OpenSession,
    C_CloseSession,
    C_CloseAllSessions,
    C_GetSessionInfo,
    C_GetOperationState,
    C_SetOperationState,
    C_Login,
    C_Logout,
    C_CreateObject,
    C_CopyObject,
    C_DestroyObject,
    C_GetObjectSize,
    C_GetAttributeValue,
    C_SetAttributeValue,
    C_FindObjectsInit,
    C_FindObjects,
    C_FindObjectsFinal,
    C_EncryptInit,
    C_Encrypt,
    C_EncryptUpdate,
    C_EncryptFinal,
    C_DecryptInit,
    C_Decrypt,
    C_DecryptUpdate,
    C_DecryptFinal,
    C_DigestInit,
    C_Digest,
    C_DigestUpdate,
    C_DigestKey,
    C_DigestFinal,
    C_SignInit,
    C_Sign,
    C_SignUpdate,
    C_SignFinal,
    C_SignRecoverInit,
    C_SignRecover,
    C_VerifyInit,
    C_Verify,
    C_VerifyUpdate,
    C_VerifyFinal,
    C_VerifyRecoverInit,
    C_VerifyRecover,
    C_DigestEncryptUpdate,
    C_DecryptDigestUpdate,
    C_SignEncryptUpdate,
    C_DecryptVerifyUpdate,
    C_GenerateKey,
    C_GenerateKeyPair,
    C_WrapKey,
    C_UnwrapKey,
    C_DeriveKey,
    C_SeedRandom,
    C_GenerateRandom,
    C_GetFunctionStatus,
    C_CancelFunction,
    C_WaitForSlotEvent,
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(ppFunctionList: *mut *const CK_FUNCTION_LIST) -> CK_RV {
    if ppFunctionList.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    unsafe {
        *ppFunctionList = &FUNCTION_LIST;
    }
    CKR_OK
}
