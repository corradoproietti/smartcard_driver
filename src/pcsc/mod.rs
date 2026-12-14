use crate::apdu::{CommandApdu, ResponseApdu};
use log::{debug, error, info, trace, warn};
use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
use std::fmt;

// FFI dlopen / dlsym per evitare dipendenze esterne
unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}
const RTLD_LAZY: c_int = 1;

// Costanti PCSC standard
pub const SCARD_SCOPE_USER: c_ulong = 0;
pub const SCARD_SCOPE_SYSTEM: c_ulong = 2;

pub const SCARD_SHARE_EXCLUSIVE: c_ulong = 1;
pub const SCARD_SHARE_SHARED: c_ulong = 2;
pub const SCARD_SHARE_DIRECT: c_ulong = 3;

pub const SCARD_PROTOCOL_UNDEFINED: c_ulong = 0x00000000;
pub const SCARD_PROTOCOL_T0: c_ulong = 0x00000001;
pub const SCARD_PROTOCOL_T1: c_ulong = 0x00000002;
pub const SCARD_PROTOCOL_ANY: c_ulong = SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1;

pub const SCARD_LEAVE_CARD: c_ulong = 0;
pub const SCARD_RESET_CARD: c_ulong = 1;
pub const SCARD_UNPOWER_CARD: c_ulong = 2;

pub const SCARD_S_SUCCESS: c_ulong = 0;
pub const SCARD_E_CANCELLED: c_ulong = 0x80100002;
pub const SCARD_E_UNKNOWN_READER: c_ulong = 0x80100009;
pub const SCARD_E_TIMEOUT: c_ulong = 0x8010000A;
pub const SCARD_E_NO_SMARTCARD: c_ulong = 0x8010000C;
pub const SCARD_E_READER_UNAVAILABLE: c_ulong = 0x80100017;
pub const SCARD_E_NO_SERVICE: c_ulong = 0x8010001D;
pub const SCARD_E_SERVICE_STOPPED: c_ulong = 0x8010001E;
pub const SCARD_E_NO_READERS_AVAILABLE: c_ulong = 0x8010002E;
pub const SCARD_W_RESET_CARD: c_ulong = 0x80100068;
pub const SCARD_W_REMOVED_CARD: c_ulong = 0x80100069;

pub const MAX_ATR_SIZE: usize = 33;
pub const SCARD_INFINITE: c_ulong = 0xFFFFFFFF;

pub const SCARD_STATE_UNAWARE: c_ulong = 0x0000;
pub const SCARD_STATE_IGNORE: c_ulong = 0x0001;
pub const SCARD_STATE_CHANGED: c_ulong = 0x0002;
pub const SCARD_STATE_UNKNOWN: c_ulong = 0x0004;
pub const SCARD_STATE_UNAVAILABLE: c_ulong = 0x0008;
pub const SCARD_STATE_EMPTY: c_ulong = 0x0010;
pub const SCARD_STATE_PRESENT: c_ulong = 0x0020;
pub const SCARD_STATE_MUTE: c_ulong = 0x0200;

/// Pseudo-reader PnP di pcsc-lite per notificare collegamento/scollegamento lettori USB.
pub const SCARD_PNP_NOTIFICATION: &str = "\\\\?PnP?\\Notification";

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct ScardReaderState {
    pub sz_reader: *const c_char,
    pub pv_user_data: *mut c_void,
    pub dw_current_state: c_ulong,
    pub dw_event_state: c_ulong,
    pub cb_atr: c_ulong,
    pub rgb_atr: [u8; MAX_ATR_SIZE],
}

impl Default for ScardReaderState {
    fn default() -> Self {
        Self {
            sz_reader: std::ptr::null(),
            pv_user_data: std::ptr::null_mut(),
            dw_current_state: SCARD_STATE_UNAWARE,
            dw_event_state: 0,
            cb_atr: 0,
            rgb_atr: [0u8; MAX_ATR_SIZE],
        }
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct ScardIoRequest {
    pub dw_protocol: c_ulong,
    pub cb_pci_length: c_ulong,
}

#[derive(Debug)]
pub enum PcscError {
    LibraryNotFound(String),
    SymbolNotFound(String),
    EstablishContextFailed(c_ulong),
    ListReadersFailed(c_ulong),
    NoReadersFound,
    ConnectFailed(c_ulong),
    TransmitFailed(c_ulong),
    StatusFailed(c_ulong),
    ApduError(String),
}

impl fmt::Display for PcscError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PcscError::LibraryNotFound(msg) => write!(f, "Libreria PC/SC non trovata: {}", msg),
            PcscError::SymbolNotFound(sym) => write!(f, "Simbolo PC/SC mancante: {}", sym),
            PcscError::EstablishContextFailed(code) => {
                write!(f, "Errore SCardEstablishContext: 0x{:08X}", code)
            }
            PcscError::ListReadersFailed(code) => {
                write!(f, "Errore SCardListReaders: 0x{:08X}", code)
            }
            PcscError::NoReadersFound => write!(f, "Nessun lettore di smart card rilevato"),
            PcscError::ConnectFailed(code) => write!(f, "Errore SCardConnect: 0x{:08X}", code),
            PcscError::TransmitFailed(code) => write!(f, "Errore SCardTransmit: 0x{:08X}", code),
            PcscError::StatusFailed(code) => write!(f, "Errore SCardStatus: 0x{:08X}", code),
            PcscError::ApduError(msg) => write!(f, "Errore protocollo APDU: {}", msg),
        }
    }
}

impl std::error::Error for PcscError {}

impl PcscError {
    /// Restituisce `true` se l'errore PC/SC indica un lettore o il demone `pcscd`
    /// momentaneamente non disponibile (es. ri-enumerazione USB dopo standby S3).
    /// Esclude esplicitamente lo slot presente ma vuoto (`SCARD_E_NO_SMARTCARD`).
    pub fn is_transient_reader_error(&self) -> bool {
        match self {
            PcscError::NoReadersFound => true,
            PcscError::EstablishContextFailed(code) => {
                matches!(*code, SCARD_E_NO_SERVICE | SCARD_E_SERVICE_STOPPED)
            }
            PcscError::ListReadersFailed(code) => matches!(
                *code,
                SCARD_E_NO_READERS_AVAILABLE | SCARD_E_NO_SERVICE | SCARD_E_SERVICE_STOPPED
            ),
            PcscError::ConnectFailed(code) => matches!(
                *code,
                SCARD_E_UNKNOWN_READER
                    | SCARD_E_READER_UNAVAILABLE
                    | SCARD_E_NO_READERS_AVAILABLE
                    | SCARD_E_NO_SERVICE
                    | SCARD_E_SERVICE_STOPPED
            ),
            _ => false,
        }
    }

    /// Restituisce `true` se il lettore è raggiungibile ma non contiene una smart card inserita.
    pub fn is_no_card_error(&self) -> bool {
        matches!(
            self,
            PcscError::ConnectFailed(code)
                if matches!(*code, SCARD_E_NO_SMARTCARD | SCARD_W_REMOVED_CARD)
        )
    }
}

type FnEstablishContext = unsafe extern "C" fn(
    dw_scope: c_ulong,
    pv_reserved1: *const c_void,
    pv_reserved2: *const c_void,
    ph_context: *mut c_ulong,
) -> c_ulong;

type FnReleaseContext = unsafe extern "C" fn(h_context: c_ulong) -> c_ulong;

type FnListReaders = unsafe extern "C" fn(
    h_context: c_ulong,
    msz_groups: *const c_char,
    msz_readers: *mut c_char,
    pcch_readers: *mut c_ulong,
) -> c_ulong;

type FnConnect = unsafe extern "C" fn(
    h_context: c_ulong,
    sz_reader: *const c_char,
    dw_share_mode: c_ulong,
    dw_preferred_protocols: c_ulong,
    ph_card: *mut c_ulong,
    pdw_active_protocol: *mut c_ulong,
) -> c_ulong;

type FnDisconnect = unsafe extern "C" fn(h_card: c_ulong, dw_disposition: c_ulong) -> c_ulong;

type FnBeginTransaction = unsafe extern "C" fn(h_card: c_ulong) -> c_ulong;

type FnEndTransaction = unsafe extern "C" fn(h_card: c_ulong, dw_disposition: c_ulong) -> c_ulong;

type FnTransmit = unsafe extern "C" fn(
    h_card: c_ulong,
    pio_send_pci: *const ScardIoRequest,
    pb_send_buffer: *const u8,
    cb_send_length: c_ulong,
    pio_recv_pci: *mut ScardIoRequest,
    pb_recv_buffer: *mut u8,
    pcb_recv_length: *mut c_ulong,
) -> c_ulong;

type FnStatus = unsafe extern "C" fn(
    h_card: c_ulong,
    msz_reader_names: *mut c_char,
    pcch_reader_len: *mut c_ulong,
    pdw_state: *mut c_ulong,
    pdw_protocol: *mut c_ulong,
    pb_atr: *mut u8,
    pcb_atr_len: *mut c_ulong,
) -> c_ulong;

type FnGetStatusChange = unsafe extern "C" fn(
    h_context: c_ulong,
    dw_timeout: c_ulong,
    rg_reader_states: *mut ScardReaderState,
    c_readers: c_ulong,
) -> c_ulong;

type FnCancel = unsafe extern "C" fn(h_context: c_ulong) -> c_ulong;

struct PcscLib {
    _handle: *mut c_void,
    scard_establish_context: FnEstablishContext,
    scard_release_context: FnReleaseContext,
    scard_list_readers: FnListReaders,
    scard_connect: FnConnect,
    scard_disconnect: FnDisconnect,
    scard_begin_transaction: FnBeginTransaction,
    scard_end_transaction: FnEndTransaction,
    scard_transmit: FnTransmit,
    scard_status: FnStatus,
    scard_get_status_change: FnGetStatusChange,
    scard_cancel: FnCancel,
}

unsafe impl Send for PcscLib {}
unsafe impl Sync for PcscLib {}

impl PcscLib {
    fn load() -> Result<Self, PcscError> {
        let candidates = [
            "libpcsclite.so.1",
            "/usr/lib64/libpcsclite.so.1",
            "/usr/lib/x86_64-linux-gnu/libpcsclite.so.1",
            "/usr/lib/libpcsclite.so.1",
            "/usr/local/lib/libpcsclite.so.1",
        ];

        let mut handle = std::ptr::null_mut();
        for candidate in &candidates {
            let c_name = CString::new(*candidate).unwrap();
            handle = unsafe { dlopen(c_name.as_ptr(), RTLD_LAZY) };
            if !handle.is_null() {
                break;
            }
        }

        if handle.is_null() {
            return Err(PcscError::LibraryNotFound(
                "Impossibile caricare libpcsclite.so.1 (verificare che pcsc-lite sia installato)".into(),
            ));
        }

        unsafe fn load_sym<T>(handle: *mut c_void, name: &str) -> Result<T, PcscError> {
            let c_str = CString::new(name).unwrap();
            let sym = unsafe { dlsym(handle, c_str.as_ptr()) };
            if sym.is_null() {
                Err(PcscError::SymbolNotFound(name.to_string()))
            } else {
                Ok(unsafe { std::mem::transmute_copy(&sym) })
            }
        }

        unsafe {
            Ok(Self {
                _handle: handle,
                scard_establish_context: load_sym(handle, "SCardEstablishContext")?,
                scard_release_context: load_sym(handle, "SCardReleaseContext")?,
                scard_list_readers: load_sym(handle, "SCardListReaders")?,
                scard_connect: load_sym(handle, "SCardConnect")?,
                scard_disconnect: load_sym(handle, "SCardDisconnect")?,
                scard_begin_transaction: load_sym(handle, "SCardBeginTransaction")?,
                scard_end_transaction: load_sym(handle, "SCardEndTransaction")?,
                scard_transmit: load_sym(handle, "SCardTransmit")?,
                scard_status: load_sym(handle, "SCardStatus")?,
                scard_get_status_change: load_sym(handle, "SCardGetStatusChange")?,
                scard_cancel: load_sym(handle, "SCardCancel")?,
            })
        }
    }
}

static PCSC_LIB: std::sync::OnceLock<Result<PcscLib, String>> = std::sync::OnceLock::new();

fn get_pcsc() -> Result<&'static PcscLib, PcscError> {
    let res = PCSC_LIB.get_or_init(|| PcscLib::load().map_err(|e| e.to_string()));
    match res {
        Ok(lib) => Ok(lib),
        Err(msg) => Err(PcscError::LibraryNotFound(msg.clone())),
    }
}

pub struct PcscContext {
    handle: c_ulong,
}

impl PcscContext {
    pub fn establish() -> Result<Self, PcscError> {
        debug!("Caricamento libreria PC/SC ed esecuzione SCardEstablishContext...");
        let lib = get_pcsc()?;
        let mut handle: c_ulong = 0;

        let mut res = unsafe {
            (lib.scard_establish_context)(
                SCARD_SCOPE_SYSTEM,
                std::ptr::null(),
                std::ptr::null(),
                &mut handle,
            )
        };

        if res != SCARD_S_SUCCESS {
            debug!("SCardEstablishContext(SYSTEM) non riuscito (0x{:08X}), ritento con SCOPE_USER...", res);
            res = unsafe {
                (lib.scard_establish_context)(
                    SCARD_SCOPE_USER,
                    std::ptr::null(),
                    std::ptr::null(),
                    &mut handle,
                )
            };
        }

        if res != SCARD_S_SUCCESS {
            error!("SCardEstablishContext fallito: 0x{:08X}", res);
            return Err(PcscError::EstablishContextFailed(res));
        }

        info!("Contesto PC/SC stabilito con successo (Handle: 0x{:08X})", handle);
        Ok(Self { handle })
    }

    pub fn list_readers(&self) -> Result<Vec<String>, PcscError> {
        trace!("Esecuzione SCardListReaders...");
        let lib = get_pcsc()?;
        let mut len: c_ulong = 0;

        let res = unsafe {
            (lib.scard_list_readers)(self.handle, std::ptr::null(), std::ptr::null_mut(), &mut len)
        };

        if res != SCARD_S_SUCCESS || len == 0 {
            warn!("SCardListReaders: nessun lettore o errore 0x{:08X}", res);
            return Err(PcscError::ListReadersFailed(res));
        }

        let mut buffer: Vec<u8> = vec![0; len as usize];
        let res = unsafe {
            (lib.scard_list_readers)(
                self.handle,
                std::ptr::null(),
                buffer.as_mut_ptr() as *mut c_char,
                &mut len,
            )
        };

        if res != SCARD_S_SUCCESS {
            error!("SCardListReaders (lettura buffer) fallito: 0x{:08X}", res);
            return Err(PcscError::ListReadersFailed(res));
        }

        let mut readers = Vec::new();
        let mut start = 0;
        for (i, &b) in buffer.iter().enumerate() {
            if b == 0 {
                if start < i {
                    if let Ok(s) = std::str::from_utf8(&buffer[start..i]) {
                        if !s.is_empty() {
                            readers.push(s.to_string());
                        }
                    }
                }
                start = i + 1;
            }
        }

        debug!("SCardListReaders: trovati {} lettori: {:?}", readers.len(), readers);
        if readers.is_empty() {
            Err(PcscError::NoReadersFound)
        } else {
            Ok(readers)
        }
    }

    pub fn connect(&self, reader_name: &str) -> Result<CardConnection, PcscError> {
        debug!("Tentativo di connessione PC/SC al lettore: '{}'...", reader_name);
        let lib = get_pcsc()?;
        let c_reader = CString::new(reader_name).map_err(|_| {
            PcscError::ConnectFailed(0x80100004)
        })?;

        let mut card_handle: c_ulong = 0;
        let mut active_proto: c_ulong = 0;

        let res = unsafe {
            (lib.scard_connect)(
                self.handle,
                c_reader.as_ptr(),
                SCARD_SHARE_SHARED,
                SCARD_PROTOCOL_ANY,
                &mut card_handle,
                &mut active_proto,
            )
        };

        if res != SCARD_S_SUCCESS {
            warn!("SCardConnect a '{}' fallito con codice: 0x{:08X}", reader_name, res);
            return Err(PcscError::ConnectFailed(res));
        }

        // Acquisisce la transazione PC/SC esclusiva per evitare interferenze tra processi concorrenti
        let _ = unsafe { (lib.scard_begin_transaction)(card_handle) };

        let proto_str = match active_proto {
            SCARD_PROTOCOL_T0 => "T=0",
            SCARD_PROTOCOL_T1 => "T=1",
            _ => "T=?",
        };
        info!("Connessione stabilita con successo al lettore '{}' (Protocollo {})", reader_name, proto_str);

        Ok(CardConnection {
            card_handle,
            protocol: active_proto,
            reader_name: reader_name.to_string(),
        })
    }

    /// Restituisce l'handle grezzo PC/SC per consentire SCardCancel da un altro thread.
    pub fn raw_handle(&self) -> c_ulong {
        self.handle
    }

    /// Attende un cambiamento di stato sui lettori/carte tramite SCardGetStatusChange.
    pub fn get_status_change(
        &self,
        timeout_ms: c_ulong,
        states: &mut [ScardReaderState],
    ) -> Result<(), c_ulong> {
        if states.is_empty() {
            return Ok(());
        }
        let lib = get_pcsc().map_err(|_| SCARD_E_NO_SERVICE)?;
        let res = unsafe {
            (lib.scard_get_status_change)(
                self.handle,
                timeout_ms,
                states.as_mut_ptr(),
                states.len() as c_ulong,
            )
        };
        if res == SCARD_S_SUCCESS {
            Ok(())
        } else {
            Err(res)
        }
    }

    /// Annulla un eventuale SCardGetStatusChange bloccante su questo contesto.
    pub fn cancel(&self) -> Result<(), c_ulong> {
        cancel_context_handle(self.handle)
    }
}

/// Annulla un SCardGetStatusChange bloccante usando il relativo SCARDCONTEXT grezzo.
pub fn cancel_context_handle(handle: c_ulong) -> Result<(), c_ulong> {
    if handle == 0 {
        return Ok(());
    }
    let lib = get_pcsc().map_err(|_| SCARD_E_NO_SERVICE)?;
    let res = unsafe { (lib.scard_cancel)(handle) };
    if res == SCARD_S_SUCCESS {
        Ok(())
    } else {
        Err(res)
    }
}

impl Drop for PcscContext {
    fn drop(&mut self) {
        if let Ok(lib) = get_pcsc() {
            unsafe {
                (lib.scard_release_context)(self.handle);
            }
        }
    }
}

pub struct CardConnection {
    card_handle: c_ulong,
    protocol: c_ulong,
    pub reader_name: String,
}

static TRACE_ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static APDU_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

/// Abilita o disabilita il trace dettagliato degli APDU su stdout
pub fn set_apdu_trace(enabled: bool) {
    TRACE_ENABLED.store(enabled, std::sync::atomic::Ordering::SeqCst);
}

/// Ritorna true se il trace APDU è abilitato (da codice o tramite variabile d'ambiente SMARTCARD_DEBUG / SMARTCARD_TRACE)
pub fn is_apdu_trace_enabled() -> bool {
    TRACE_ENABLED.load(std::sync::atomic::Ordering::SeqCst)
        || std::env::var("SMARTCARD_DEBUG").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false)
        || std::env::var("SMARTCARD_TRACE").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false)
}

impl CardConnection {
    pub fn transmit(&self, apdu: &CommandApdu) -> Result<ResponseApdu, PcscError> {
        let lib = get_pcsc()?;
        let raw_apdu = apdu.to_bytes();
        let tracing = is_apdu_trace_enabled();
        let seq = APDU_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let start_time = std::time::Instant::now();

        let ins_name = match apdu.ins {
            0xA4 => "SELECT",
            0x20 => "VERIFY PIN",
            0x24 => "CHANGE PIN",
            0x2C => "UNBLOCK PIN (RESET RETRY)",
            0x22 => "MSE (Manage Security Environment)",
            0x2A => "PSO (Perform Security Operation)",
            0xB0 => "READ BINARY",
            0xB2 => "READ RECORD",
            0x84 => "GET CHALLENGE",
            0xC0 => "GET RESPONSE",
            _ => "APDU COMMAND",
        };

        let is_sensitive_pin_apdu =
            (apdu.ins == 0x20 || apdu.ins == 0x24 || apdu.ins == 0x2C) && !apdu.data.is_empty();

        let data_hex = if is_sensitive_pin_apdu {
            format!("[{} REDACTED PIN/PUK bytes]", apdu.data.len())
        } else if apdu.data.len() > 64 {
            format!("{} ... (totale {} byte)", apdu.data[..64].iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" "), apdu.data.len())
        } else {
            apdu.data.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ")
        };

        trace!(
            "APDU #{:02} >> TX ({} byte): CLA={:02X} INS={:02X} ({}) P1={:02X} P2={:02X} Lc={} Data=[{}]",
            seq, raw_apdu.len(), apdu.cla, apdu.ins, ins_name, apdu.p1, apdu.p2, apdu.data.len(), data_hex
        );

        if tracing {
            let tx_hex = if is_sensitive_pin_apdu {
                format!(
                    "{:02X} {:02X} {:02X} {:02X} {:02X} [REDACTED]",
                    apdu.cla, apdu.ins, apdu.p1, apdu.p2, apdu.data.len()
                )
            } else {
                raw_apdu.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ")
            };
            eprintln!("┌─── [APDU #{:02}] {} ────────────────────────────────────", seq, ins_name);
            eprintln!("│ >> TX ({} byte): {}", raw_apdu.len(), tx_hex);
            eprintln!("│    CLA: 0x{:02X}, INS: 0x{:02X} ({}), P1: 0x{:02X}, P2: 0x{:02X}, Lc: {}", 
                apdu.cla, apdu.ins, ins_name, apdu.p1, apdu.p2, apdu.data.len());
            if !apdu.data.is_empty() {
                eprintln!("│    Data: {}", data_hex);
            }
            if let Some(le) = apdu.le {
                eprintln!("│    Le: {}", le);
            }
        }

        let io_req = ScardIoRequest {
            dw_protocol: self.protocol,
            cb_pci_length: std::mem::size_of::<ScardIoRequest>() as c_ulong,
        };

        let mut recv_buf: Vec<u8> = vec![0; 4096];
        let mut recv_len: c_ulong = recv_buf.len() as c_ulong;

        let res = unsafe {
            (lib.scard_transmit)(
                self.card_handle,
                &io_req,
                raw_apdu.as_ptr(),
                raw_apdu.len() as c_ulong,
                std::ptr::null_mut(),
                recv_buf.as_mut_ptr(),
                &mut recv_len,
            )
        };

        let elapsed = start_time.elapsed();

        if res != SCARD_S_SUCCESS {
            error!("APDU #{:02} ❌ PCSC TRANSMIT ERROR: 0x{:08X}", seq, res);
            if tracing {
                eprintln!("│ ❌ PCSC TRANSMIT ERROR: 0x{:08X}", res);
                eprintln!("└────────────────────────────────────────────────────────");
            }
            return Err(PcscError::TransmitFailed(res));
        }

        recv_buf.truncate(recv_len as usize);
        let resp = ResponseApdu::from_raw(&recv_buf).map_err(|e| PcscError::ApduError(e.to_string()))?;

        trace!(
            "APDU #{:02} << RX ({} byte): SW=0x{:04X} ({}) [in {:.2?}]",
            seq, recv_buf.len(), resp.status.0, resp.status, elapsed
        );

        if tracing {
            let rx_hex = recv_buf.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
            let status_icon = if resp.is_success() { "✅" } else if resp.status.0 == 0x6982 { "⚠️" } else { "❌" };
            eprintln!("│ << RX ({} byte): {} (tempo: {:.2?})", recv_buf.len(), rx_hex, elapsed);
            eprintln!("│ {} SW: {} [0x{:04X}]", status_icon, resp.status, resp.status.0);
            if !resp.data.is_empty() {
                let d_hex = if resp.data.len() > 64 {
                    format!("{} ... (totale {} byte)", resp.data[..64].iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" "), resp.data.len())
                } else {
                    resp.data.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ")
                };
                eprintln!("│    Payload: {}", d_hex);
            }
            if resp.status.0 == 0x6982 {
                eprintln!("│    💡 DUMP DIAGNOSTICO: 0x6982 = Security status not satisfied.");
                eprintln!("│       Nel Modello ATe Oberthur/IDEMIA, il PIN di Firma (0x9D) richiede");
                eprintln!("│       la previa validazione del PIN Carta (P2=0x90) nello stesso DF 14 00 90 02.");
            }
            eprintln!("└────────────────────────────────────────────────────────");
        }

        Ok(resp)
    }

    pub fn get_atr(&self) -> Result<Vec<u8>, PcscError> {
        trace!("Esecuzione SCardStatus per lettura ATR...");
        let lib = get_pcsc()?;
        let mut reader_name_buf: Vec<c_char> = vec![0; 256];
        let mut reader_name_len: c_ulong = reader_name_buf.len() as c_ulong;
        let mut state: c_ulong = 0;
        let mut protocol: c_ulong = 0;
        let mut atr_buf: Vec<u8> = vec![0; 64];
        let mut atr_len: c_ulong = atr_buf.len() as c_ulong;

        let res = unsafe {
            (lib.scard_status)(
                self.card_handle,
                reader_name_buf.as_mut_ptr(),
                &mut reader_name_len,
                &mut state,
                &mut protocol,
                atr_buf.as_mut_ptr(),
                &mut atr_len,
            )
        };

        if res != SCARD_S_SUCCESS {
            warn!("SCardStatus fallito: 0x{:08X}", res);
            return Err(PcscError::StatusFailed(res));
        }

        atr_buf.truncate(atr_len as usize);
        let atr_hex = atr_buf.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
        debug!("ATR rilevato ({} byte): {}", atr_buf.len(), atr_hex);
        Ok(atr_buf)
    }

    pub fn select_path_from_mf(&self, path: &[u8]) -> Result<ResponseApdu, PcscError> {
        let sel_mf = CommandApdu::new(0x00, 0xA4, 0x00, 0x00).with_data(&[0x3F, 0x00]);
        let mf_resp = self.transmit(&sel_mf)?;
        if path.is_empty() {
            return Ok(mf_resp);
        }
        let apdu = CommandApdu::select_path_from_mf(path).with_le(256);
        self.transmit(&apdu)
    }

    pub fn read_full_ef(&self) -> Result<Vec<u8>, PcscError> {
        let mut offset: u16 = 0;
        let mut full_data = Vec::new();
        let chunk_size: u8 = 0xF0;

        loop {
            let apdu = CommandApdu::read_binary(offset, chunk_size);
            let resp = self.transmit(&apdu)?;

            if !resp.is_success() && !resp.status.has_more_bytes() {
                if resp.status.0 == 0x6B00 || resp.status.0 == 0x6A82 {
                    break;
                }
                let apdu_small = CommandApdu::read_binary(offset, 16);
                let resp_small = self.transmit(&apdu_small)?;
                if !resp_small.is_success() {
                    break;
                }
                if resp_small.data.is_empty() {
                    break;
                }
                full_data.extend_from_slice(&resp_small.data);
                break;
            }

            if resp.data.is_empty() {
                break;
            }

            let len = resp.data.len();
            full_data.extend_from_slice(&resp.data);
            offset += len as u16;

            if len < chunk_size as usize {
                break;
            }
        }

        Ok(full_data)
    }
}

impl Drop for CardConnection {
    fn drop(&mut self) {
        if let Ok(lib) = get_pcsc() {
            unsafe {
                let _ = (lib.scard_end_transaction)(self.card_handle, SCARD_LEAVE_CARD);
                (lib.scard_disconnect)(self.card_handle, SCARD_LEAVE_CARD);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transient_reader_error_classification() {
        assert!(PcscError::NoReadersFound.is_transient_reader_error());
        assert!(PcscError::ListReadersFailed(SCARD_E_NO_READERS_AVAILABLE).is_transient_reader_error());
        assert!(PcscError::ConnectFailed(SCARD_E_UNKNOWN_READER).is_transient_reader_error());
        assert!(PcscError::ConnectFailed(SCARD_E_READER_UNAVAILABLE).is_transient_reader_error());
        assert!(PcscError::EstablishContextFailed(SCARD_E_NO_SERVICE).is_transient_reader_error());

        // Lettore presente ma senza carta: non deve mai triggerare attese/retry
        assert!(!PcscError::ConnectFailed(SCARD_E_NO_SMARTCARD).is_transient_reader_error());
        assert!(!PcscError::ConnectFailed(SCARD_W_REMOVED_CARD).is_transient_reader_error());
        assert!(PcscError::ConnectFailed(SCARD_E_NO_SMARTCARD).is_no_card_error());
        assert!(PcscError::ConnectFailed(SCARD_W_REMOVED_CARD).is_no_card_error());
    }
}
