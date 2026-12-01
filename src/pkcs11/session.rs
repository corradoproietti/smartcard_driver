//! Gestione delle Sessioni PKCS#11 e stato crittografico.

use std::collections::HashMap;
use std::ffi::c_ulong;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use log::{debug, error, info, warn};

use super::objects::ObjectStore;
use super::pin_prompt::{prompt_card_pin, prompt_signature_pin};
use super::types::*;
use crate::apdu::StatusWord;
use crate::card::ate_obth::AteOberthurDriver;
use crate::card::cardos::CardOsDriver;
use crate::card::incard::IncardDriver;
use crate::card::{detect_card_model, CardDriver, CardModel, PinType};
use crate::crypto::{
    emsa_pss_encode, encode_sha1_digest_info, encode_sha256_digest_info,
    encode_sha384_digest_info, encode_sha512_digest_info, sha1, sha256, sha384, sha512,
    PssHashAlg,
};
use crate::pcsc::{CardConnection, PcscContext};

fn zeroize_string(s: &mut String) {
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

pub fn instantiate_driver(model: CardModel) -> Box<dyn CardDriver> {
    match model {
        CardModel::AteOberthurCosmo => Box::new(AteOberthurDriver::new()),
        CardModel::IncardCmd2 => Box::new(IncardDriver::new(false)),
        CardModel::IncardCmcc => Box::new(IncardDriver::new(true)),
        CardModel::CardOsCmd1 => Box::new(CardOsDriver::new()),
        CardModel::Unknown => Box::new(AteOberthurDriver::new()),
    }
}

struct ActiveCardSession {
    conn: CardConnection,
    driver: Box<dyn CardDriver>,
    _ctx: PcscContext,
}

fn connect_card_driver() -> Result<ActiveCardSession, CK_RV> {
    let pcsc_ctx = PcscContext::establish().map_err(|_| CKR_DEVICE_ERROR)?;
    let readers = match pcsc_ctx.list_readers() {
        Ok(r) if !r.is_empty() => r,
        _ => return Err(CKR_TOKEN_NOT_PRESENT),
    };
    let conn = pcsc_ctx.connect(&readers[0]).map_err(|_| CKR_DEVICE_ERROR)?;
    let model = conn
        .get_atr()
        .map(|a| detect_card_model(&a))
        .unwrap_or(CardModel::AteOberthurCosmo);
    let driver = instantiate_driver(model);
    Ok(ActiveCardSession {
        conn,
        driver,
        _ctx: pcsc_ctx,
    })
}

#[derive(Debug, Clone)]
pub struct SigningContext {
    pub key_handle: CK_OBJECT_HANDLE,
    pub mechanism: CK_MECHANISM_TYPE,
    pub pss_params: Option<CK_RSA_PKCS_PSS_PARAMS>,
    pub buffer: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub handle: CK_SESSION_HANDLE,
    pub slot_id: CK_SLOT_ID,
    pub flags: CK_FLAGS,
    pub state: CK_STATE,
    pub device_error: c_ulong,
    pub cached_pin_carta: Option<String>,
    pub cached_pin_firma: Option<String>,
    pub cached_puk: Option<(PinType, String)>,
    pub find_objects_results: Option<Vec<CK_OBJECT_HANDLE>>,
    pub signing_ctx: Option<SigningContext>,
}

impl Session {
    pub fn new(handle: CK_SESSION_HANDLE, slot_id: CK_SLOT_ID, flags: CK_FLAGS) -> Self {
        let state = if (flags & CKF_RW_SESSION) != 0 {
            CKS_RW_PUBLIC_SESSION
        } else {
            CKS_RO_PUBLIC_SESSION
        };
        Self {
            handle,
            slot_id,
            flags,
            state,
            device_error: 0,
            cached_pin_carta: None,
            cached_pin_firma: None,
            cached_puk: None,
            find_objects_results: None,
            signing_ctx: None,
        }
    }

    pub fn is_logged_in(&self) -> bool {
        self.state == CKS_RO_USER_FUNCTIONS || self.state == CKS_RW_USER_FUNCTIONS
    }

    pub fn clear_sensitive_pins(&mut self) {
        if let Some(ref mut p) = self.cached_pin_carta {
            zeroize_string(p);
        }
        self.cached_pin_carta = None;

        if let Some(ref mut p) = self.cached_pin_firma {
            zeroize_string(p);
        }
        self.cached_pin_firma = None;

        if let Some((_, ref mut p)) = self.cached_puk {
            zeroize_string(p);
        }
        self.cached_puk = None;
    }

    fn apply_pin_status(&mut self, sw: StatusWord) -> CK_RV {
        self.device_error = sw.0 as c_ulong;
        if sw.is_success() {
            CKR_OK
        } else if sw.is_pin_blocked() {
            CKR_PIN_LOCKED
        } else if sw.is_security_status_not_satisfied() {
            CKR_USER_NOT_LOGGED_IN
        } else {
            CKR_PIN_INCORRECT
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.clear_sensitive_pins();
    }
}

pub struct SessionManager {
    sessions: Mutex<HashMap<CK_SESSION_HANDLE, Session>>,
    token_pin_carta: Mutex<Option<String>>,
    next_handle: AtomicU64,
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            token_pin_carta: Mutex::new(None),
            next_handle: AtomicU64::new(1),
        }
    }

    pub fn clear_token_login(&self) {
        if let Ok(mut tp) = self.token_pin_carta.lock() {
            if let Some(ref mut p) = *tp {
                zeroize_string(p);
            }
            *tp = None;
        }
        if let Ok(mut map) = self.sessions.lock() {
            for s in map.values_mut() {
                s.clear_sensitive_pins();
                s.state = if (s.flags & CKF_RW_SESSION) != 0 {
                    CKS_RW_PUBLIC_SESSION
                } else {
                    CKS_RO_PUBLIC_SESSION
                };
            }
        }
    }

    pub fn open_session(&self, slot_id: CK_SLOT_ID, flags: CK_FLAGS) -> Result<CK_SESSION_HANDLE, CK_RV> {
        let handle = self.next_handle.fetch_add(1, Ordering::SeqCst) as CK_SESSION_HANDLE;
        let mut session = Session::new(handle, slot_id, flags);
        if let Ok(tp) = self.token_pin_carta.lock() {
            if let Some(ref pin) = *tp {
                session.cached_pin_carta = Some(pin.clone());
                session.state = if (flags & CKF_RW_SESSION) != 0 {
                    CKS_RW_USER_FUNCTIONS
                } else {
                    CKS_RO_USER_FUNCTIONS
                };
            }
        }
        let mut map = self.sessions.lock().unwrap();
        map.insert(handle, session);
        debug!("Sessione PKCS#11 aperta con successo (Handle: {})", handle);
        Ok(handle)
    }

    pub fn close_session(&self, handle: CK_SESSION_HANDLE) -> CK_RV {
        let mut map = self.sessions.lock().unwrap();
        if map.remove(&handle).is_some() {
            debug!("Sessione PKCS#11 chiusa (Handle: {})", handle);
            CKR_OK
        } else {
            CKR_SESSION_HANDLE_INVALID
        }
    }

    pub fn close_all_sessions(&self, _slot_id: CK_SLOT_ID) -> CK_RV {
        if let Ok(mut tp) = self.token_pin_carta.lock() {
            if let Some(ref mut p) = *tp {
                zeroize_string(p);
            }
            *tp = None;
        }
        let mut map = self.sessions.lock().unwrap();
        map.clear();
        debug!("Tutte le sessioni PKCS#11 sono state chiuse.");
        CKR_OK
    }

    pub fn get_session_info(&self, handle: CK_SESSION_HANDLE, p_info: *mut CK_SESSION_INFO) -> CK_RV {
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let map = self.sessions.lock().unwrap();
        let session = match map.get(&handle) {
            Some(s) => s,
            None => return CKR_SESSION_HANDLE_INVALID,
        };

        unsafe {
            (*p_info).slot_id = session.slot_id;
            (*p_info).state = session.state;
            (*p_info).flags = session.flags;
            (*p_info).device_error = session.device_error;
        }
        CKR_OK
    }

    pub fn login(&self, handle: CK_SESSION_HANDLE, user_type: CK_USER_TYPE, pin_str: &str) -> CK_RV {
        let token_pin_fallback = self.token_pin_carta.lock().ok().and_then(|tp| tp.clone());
        let mut map = self.sessions.lock().unwrap();
        let session = match map.get_mut(&handle) {
            Some(s) => s,
            None => return CKR_SESSION_HANDLE_INVALID,
        };

        if user_type == CKU_SO {
            let (pin_type, puk_clean) = if let Some(rest) = pin_str.strip_prefix("SIG:") {
                (PinType::SignaturePin, rest.to_string())
            } else if let Some(rest) = pin_str.strip_prefix("CNS:") {
                (PinType::CardPin, rest.to_string())
            } else {
                (PinType::CardPin, pin_str.to_string())
            };
            session.cached_puk = Some((pin_type, puk_clean));
            session.state = CKS_RW_SO_FUNCTIONS;
            session.device_error = 0x9000;
            return CKR_OK;
        }

        if user_type == CKU_CONTEXT_SPECIFIC {
            info!("Esecuzione C_Login(CKU_CONTEXT_SPECIFIC) per autorizzazione Firma Qualificata...");
            // Se siamo dentro un'operazione di firma attiva (C_SignInit già chiamato),
            // memorizza il PIN Firma per la successiva C_Sign / C_SignFinal
            if session.signing_ctx.is_some() {
                let pin_to_use = if let Ok(env_pin) = std::env::var("ATE_SIGN_PIN") {
                    env_pin.trim().to_string()
                } else if let Ok(env_pin) = std::env::var("SMARTCARD_SIGN_PIN") {
                    env_pin.trim().to_string()
                } else if !pin_str.is_empty() && Some(pin_str) != session.cached_pin_carta.as_deref() {
                    pin_str.to_string()
                } else {
                    match prompt_signature_pin() {
                        Ok(p) => p,
                        Err(e) => {
                            warn!("Richiesta PIN Firma annullata: {}", e);
                            return CKR_CANCEL;
                        }
                    }
                };
                session.cached_pin_firma = Some(pin_to_use);
                session.device_error = 0x9000;
                return CKR_OK;
            }

            // Altrimenti esegue la verifica hardware diretta del PIN Firma (sotto Secure Messaging)
            let (mut pin_carta_opt, mut pin_firma_eff) = if let Some((pc, pf)) = pin_str.split_once('\x1F') {
                let pc_opt = if pc.trim().is_empty() { None } else { Some(pc.trim().to_string()) };
                (pc_opt, pf.trim().to_string())
            } else {
                (
                    session.cached_pin_carta.clone().or(token_pin_fallback),
                    pin_str.trim().to_string(),
                )
            };

            let active = match connect_card_driver() {
                Ok(cd) => cd,
                Err(rv) => {
                    if let Some(ref mut pc) = pin_carta_opt {
                        zeroize_string(pc);
                    }
                    zeroize_string(&mut pin_firma_eff);
                    return rv;
                }
            };

            let sw_res = active.driver.verify_signature_pin_hierarchical(&active.conn, &pin_firma_eff, pin_carta_opt.as_deref());
            if let Some(ref mut pc) = pin_carta_opt {
                zeroize_string(pc);
            }
            let sw = match sw_res {
                Ok(s) => s,
                Err(e) => {
                    zeroize_string(&mut pin_firma_eff);
                    error!("Errore APDU SM durante verifica PIN Firma: {}", e);
                    session.device_error = 0;
                    return CKR_DEVICE_ERROR;
                }
            };

            let rv = session.apply_pin_status(sw);
            if rv == CKR_OK {
                if let Some(ref mut old) = session.cached_pin_firma {
                    zeroize_string(old);
                }
                session.cached_pin_firma = Some(pin_firma_eff);
            } else {
                zeroize_string(&mut pin_firma_eff);
            }
            return rv;
        }

        if user_type != CKU_USER {
            warn!("Login rifiutato: tipo utente {:?} non supportato", user_type);
            return CKR_USER_TYPE_INVALID;
        }

        let effective_pin = if (pin_str.is_empty() || pin_str == "ENV")
            && std::env::var("ATE_CARD_PIN").is_ok()
        {
            std::env::var("ATE_CARD_PIN").unwrap_or_default().trim().to_string()
        } else {
            pin_str.to_string()
        };

        info!("Esecuzione C_Login con PIN Carta ({} caratteri)...", effective_pin.len());

        // Verifica hardware del PIN Carta
        let active = match connect_card_driver() {
            Ok(cd) => cd,
            Err(rv) => return rv,
        };
        let sw = match active.driver.verify_pin(&active.conn, PinType::CardPin, &effective_pin) {
            Ok(s) => s,
            Err(e) => {
                error!("Errore APDU durante C_Login: {}", e);
                session.device_error = 0;
                return CKR_DEVICE_ERROR;
            }
        };

        let rv = session.apply_pin_status(sw);
        if rv == CKR_OK {
            if let Ok(mut tp) = self.token_pin_carta.lock() {
                if let Some(ref mut old) = *tp {
                    zeroize_string(old);
                }
                *tp = Some(effective_pin.clone());
            }
            for s in map.values_mut() {
                if let Some(ref mut old) = s.cached_pin_carta {
                    zeroize_string(old);
                }
                s.cached_pin_carta = Some(effective_pin.clone());
                s.state = if (s.flags & CKF_RW_SESSION) != 0 {
                    CKS_RW_USER_FUNCTIONS
                } else {
                    CKS_RO_USER_FUNCTIONS
                };
                s.device_error = 0x9000;
            }
            info!("C_Login completato con successo (90 00). Stato di tutte le sessioni del token aggiornato a USER_FUNCTIONS.");
        } else if rv == CKR_PIN_LOCKED {
            warn!("C_Login fallito: PIN Carta bloccato (SW: {})", sw);
        } else if rv == CKR_PIN_INCORRECT {
            warn!("C_Login fallito: PIN Carta errato (SW: {})", sw);
        }
        rv
    }

    pub fn set_pin(&self, handle: CK_SESSION_HANDLE, old_pin_str: &str, new_pin_str: &str) -> CK_RV {
        let mut map = self.sessions.lock().unwrap();
        let session = match map.get_mut(&handle) {
            Some(s) => s,
            None => return CKR_SESSION_HANDLE_INVALID,
        };

        let (pin_type, old_clean) = if let Some(rest) = old_pin_str.strip_prefix("SIG:") {
            (PinType::SignaturePin, rest)
        } else if let Some(rest) = old_pin_str.strip_prefix("CNS:") {
            (PinType::CardPin, rest)
        } else {
            (PinType::CardPin, old_pin_str)
        };

        let active = match connect_card_driver() {
            Ok(cd) => cd,
            Err(rv) => return rv,
        };

        let sw = match active.driver.change_pin(&active.conn, pin_type, old_clean, new_pin_str) {
            Ok(s) => s,
            Err(e) => {
                error!("Errore APDU durante C_SetPIN: {}", e);
                session.device_error = 0;
                return CKR_DEVICE_ERROR;
            }
        };

        session.apply_pin_status(sw)
    }

    pub fn init_pin(&self, handle: CK_SESSION_HANDLE, new_pin_str: &str) -> CK_RV {
        let mut map = self.sessions.lock().unwrap();
        let session = match map.get_mut(&handle) {
            Some(s) => s,
            None => return CKR_SESSION_HANDLE_INVALID,
        };

        let (pin_type, mut puk, mut new_pin) = if let Some((p_type, cached_puk)) = session.cached_puk.clone() {
            (p_type, cached_puk, new_pin_str.to_string())
        } else if let Some(rest) = new_pin_str.strip_prefix("SIG:") {
            if let Some((p, np)) = rest.split_once('\x1F') {
                (PinType::SignaturePin, p.to_string(), np.to_string())
            } else {
                return CKR_USER_NOT_LOGGED_IN;
            }
        } else if let Some(rest) = new_pin_str.strip_prefix("CNS:") {
            if let Some((p, np)) = rest.split_once('\x1F') {
                (PinType::CardPin, p.to_string(), np.to_string())
            } else {
                return CKR_USER_NOT_LOGGED_IN;
            }
        } else {
            return CKR_USER_NOT_LOGGED_IN;
        };

        let active = match connect_card_driver() {
            Ok(cd) => cd,
            Err(rv) => {
                zeroize_string(&mut puk);
                zeroize_string(&mut new_pin);
                return rv;
            }
        };

        let sw_res = active.driver.unblock_pin(&active.conn, pin_type, &puk, &new_pin);
        zeroize_string(&mut puk);
        zeroize_string(&mut new_pin);
        let sw = match sw_res {
            Ok(s) => s,
            Err(e) => {
                error!("Errore APDU durante C_InitPIN: {}", e);
                session.device_error = 0;
                return CKR_DEVICE_ERROR;
            }
        };

        session.apply_pin_status(sw)
    }

    pub fn logout(&self, handle: CK_SESSION_HANDLE) -> CK_RV {
        let mut map = self.sessions.lock().unwrap();
        if !map.contains_key(&handle) {
            return CKR_SESSION_HANDLE_INVALID;
        }

        if let Ok(mut tp) = self.token_pin_carta.lock() {
            if let Some(ref mut old) = *tp {
                zeroize_string(old);
            }
            *tp = None;
        }

        for s in map.values_mut() {
            s.clear_sensitive_pins();
            s.state = if (s.flags & CKF_RW_SESSION) != 0 {
                CKS_RW_PUBLIC_SESSION
            } else {
                CKS_RO_PUBLIC_SESSION
            };
        }
        info!("C_Logout completato. Stato di tutte le sessioni del token riportato a PUBLIC_SESSION.");
        CKR_OK
    }

    pub fn find_objects_init(&self, handle: CK_SESSION_HANDLE, template: &[CK_ATTRIBUTE], store: &ObjectStore) -> CK_RV {
        let token_logged_in = self.token_pin_carta.lock().map(|tp| tp.is_some()).unwrap_or(false);
        let mut map = self.sessions.lock().unwrap();
        let session = match map.get_mut(&handle) {
            Some(s) => s,
            None => return CKR_SESSION_HANDLE_INVALID,
        };

        let is_logged_in = session.is_logged_in() || token_logged_in;
        let matches = store.find_objects(template, is_logged_in);
        debug!("C_FindObjectsInit: trovati {} oggetti corrispondenti al template (logged_in={})", matches.len(), is_logged_in);
        session.find_objects_results = Some(matches);
        CKR_OK
    }

    pub fn find_objects(
        &self,
        handle: CK_SESSION_HANDLE,
        ph_object: *mut CK_OBJECT_HANDLE,
        ul_max_object_count: c_ulong,
        pul_object_count: *mut c_ulong,
    ) -> CK_RV {
        if ph_object.is_null() || pul_object_count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let mut map = self.sessions.lock().unwrap();
        let session = match map.get_mut(&handle) {
            Some(s) => s,
            None => return CKR_SESSION_HANDLE_INVALID,
        };

        let results = match &mut session.find_objects_results {
            Some(r) => r,
            None => return CKR_OPERATION_NOT_INITIALIZED,
        };

        let to_take = std::cmp::min(ul_max_object_count as usize, results.len());
        let chunk: Vec<CK_OBJECT_HANDLE> = results.drain(0..to_take).collect();

        unsafe {
            for (i, h) in chunk.iter().enumerate() {
                *ph_object.add(i) = *h;
            }
            *pul_object_count = chunk.len() as c_ulong;
        }

        CKR_OK
    }

    pub fn find_objects_final(&self, handle: CK_SESSION_HANDLE) -> CK_RV {
        let mut map = self.sessions.lock().unwrap();
        let session = match map.get_mut(&handle) {
            Some(s) => s,
            None => return CKR_SESSION_HANDLE_INVALID,
        };

        if session.find_objects_results.is_none() {
            return CKR_OPERATION_NOT_INITIALIZED;
        }

        session.find_objects_results = None;
        CKR_OK
    }

    pub fn sign_init(&self, handle: CK_SESSION_HANDLE, p_mechanism: *mut CK_MECHANISM, h_key: CK_OBJECT_HANDLE) -> CK_RV {
        if p_mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let mech_type = unsafe { (*p_mechanism).mechanism };
        match mech_type {
            CKM_RSA_PKCS
            | CKM_RSA_X_509
            | CKM_SHA1_RSA_PKCS
            | CKM_SHA256_RSA_PKCS
            | CKM_SHA384_RSA_PKCS
            | CKM_SHA512_RSA_PKCS
            | CKM_RSA_PKCS_PSS
            | CKM_SHA1_RSA_PKCS_PSS
            | CKM_SHA256_RSA_PKCS_PSS
            | CKM_SHA384_RSA_PKCS_PSS
            | CKM_SHA512_RSA_PKCS_PSS => {}
            _ => {
                warn!("C_SignInit: meccanismo 0x{:08X} non supportato", mech_type);
                return CKR_MECHANISM_INVALID;
            }
        }

        let pss_params = unsafe {
            if !(*p_mechanism).pParameter.is_null()
                && ((*p_mechanism).ulParameterLen as usize) >= std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>()
            {
                Some(*((*p_mechanism).pParameter as *const CK_RSA_PKCS_PSS_PARAMS))
            } else {
                None
            }
        };

        let mut map = self.sessions.lock().unwrap();
        let session = match map.get_mut(&handle) {
            Some(s) => s,
            None => return CKR_SESSION_HANDLE_INVALID,
        };

        if session.signing_ctx.is_some() {
            return CKR_OPERATION_ACTIVE;
        }

        // Verifica che la chiave sia valida (Handle 5 per Firma Qualificata o 6 per CNS0)
        if h_key != 5 && h_key != 6 {
            warn!("C_SignInit: chiave handle {} non valida per la firma", h_key);
            return CKR_KEY_HANDLE_INVALID;
        }

        session.signing_ctx = Some(SigningContext {
            key_handle: h_key,
            mechanism: mech_type,
            pss_params,
            buffer: Vec::new(),
        });

        debug!("C_SignInit completato con successo (Key: {}, Mech: 0x{:08X})", h_key, mech_type);
        CKR_OK
    }

    pub fn sign_update(&self, handle: CK_SESSION_HANDLE, data: &[u8]) -> CK_RV {
        let mut map = self.sessions.lock().unwrap();
        let session = match map.get_mut(&handle) {
            Some(s) => s,
            None => return CKR_SESSION_HANDLE_INVALID,
        };

        let ctx = match &mut session.signing_ctx {
            Some(c) => c,
            None => return CKR_OPERATION_NOT_INITIALIZED,
        };

        ctx.buffer.extend_from_slice(data);
        CKR_OK
    }

    fn clear_session_signing_ctx(&self, handle: CK_SESSION_HANDLE) {
        if let Ok(mut map) = self.sessions.lock() {
            if let Some(session) = map.get_mut(&handle) {
                session.signing_ctx = None;
                if let Some(ref mut pf) = session.cached_pin_firma {
                    zeroize_string(pf);
                }
                session.cached_pin_firma = None;
            }
        }
    }

    pub fn sign_final(
        &self,
        handle: CK_SESSION_HANDLE,
        p_signature: *mut u8,
        pul_signature_len: *mut c_ulong,
    ) -> CK_RV {
        if pul_signature_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let token_pin_fallback = self.token_pin_carta.lock().ok().and_then(|tp| tp.clone());

        let (key_handle, mechanism, pss_params, data_to_sign, cached_pin_carta, cached_pin_firma) = {
            let map = self.sessions.lock().unwrap();
            let session = match map.get(&handle) {
                Some(s) => s,
                None => return CKR_SESSION_HANDLE_INVALID,
            };

            let ctx = match &session.signing_ctx {
                Some(c) => c,
                None => return CKR_OPERATION_NOT_INITIALIZED,
            };

            (
                ctx.key_handle,
                ctx.mechanism,
                ctx.pss_params,
                ctx.buffer.clone(),
                session.cached_pin_carta.clone().or(token_pin_fallback),
                session.cached_pin_firma.clone(),
            )
        };

        if p_signature.is_null() {
            unsafe {
                *pul_signature_len = 256;
            }
            return CKR_OK;
        }

        unsafe {
            if *pul_signature_len < 256 {
                *pul_signature_len = 256;
                return CKR_BUFFER_TOO_SMALL;
            }
        }

        // Da questo punto in poi l'operazione di firma è sempre terminata (OASIS PKCS#11 v2.40 Sec. 5.11)
        self.clear_session_signing_ctx(handle);

        // Calcola il digest o la formattazione DigestInfo / EMSA-PSS a seconda del meccanismo
        let digest_info = match mechanism {
            CKM_RSA_X_509 => {
                if data_to_sign.len() > 256 {
                    return CKR_DATA_LEN_RANGE;
                } else if data_to_sign.len() == 256 {
                    data_to_sign
                } else {
                    let mut padded = vec![0u8; 256 - data_to_sign.len()];
                    padded.extend_from_slice(&data_to_sign);
                    padded
                }
            }
            CKM_SHA1_RSA_PKCS => {
                let hash = sha1(&data_to_sign);
                encode_sha1_digest_info(&hash)
            }
            CKM_SHA256_RSA_PKCS => {
                let hash = sha256(&data_to_sign);
                encode_sha256_digest_info(&hash)
            }
            CKM_SHA384_RSA_PKCS => {
                let hash = sha384(&data_to_sign);
                encode_sha384_digest_info(&hash)
            }
            CKM_SHA512_RSA_PKCS => {
                let hash = sha512(&data_to_sign);
                encode_sha512_digest_info(&hash)
            }
            CKM_RSA_PKCS => {
                if data_to_sign.len() == 32 && data_to_sign[0] != 0x30 {
                    let mut hash = [0u8; 32];
                    hash.copy_from_slice(&data_to_sign);
                    encode_sha256_digest_info(&hash)
                } else if data_to_sign.len() == 20 && data_to_sign[0] != 0x30 {
                    let mut hash = [0u8; 20];
                    hash.copy_from_slice(&data_to_sign);
                    encode_sha1_digest_info(&hash)
                } else if data_to_sign.len() == 48 && data_to_sign[0] != 0x30 {
                    let mut hash = [0u8; 48];
                    hash.copy_from_slice(&data_to_sign);
                    encode_sha384_digest_info(&hash)
                } else if data_to_sign.len() == 64 && data_to_sign[0] != 0x30 {
                    let mut hash = [0u8; 64];
                    hash.copy_from_slice(&data_to_sign);
                    encode_sha512_digest_info(&hash)
                } else {
                    // Dati già formattati (es. DigestInfo ASN.1 DER, TLS MD5+SHA1 36 byte, o blocco BT1 256 byte)
                    data_to_sign
                }
            }
            CKM_RSA_PKCS_PSS => {
                let hash_alg = match pss_params.map(|p| p.hashAlg) {
                    Some(CKM_SHA_1) => PssHashAlg::Sha1,
                    Some(CKM_SHA256) => PssHashAlg::Sha256,
                    Some(CKM_SHA384) => PssHashAlg::Sha384,
                    Some(CKM_SHA512) => PssHashAlg::Sha512,
                    _ => match data_to_sign.len() {
                        20 => PssHashAlg::Sha1,
                        48 => PssHashAlg::Sha384,
                        64 => PssHashAlg::Sha512,
                        _ => PssHashAlg::Sha256,
                    },
                };
                let s_len = pss_params
                    .map(|p| p.sLen as usize)
                    .unwrap_or_else(|| hash_alg.hash_len());
                let m_hash = if data_to_sign.len() == hash_alg.hash_len() {
                    data_to_sign
                } else {
                    hash_alg.hash(&data_to_sign)
                };
                match emsa_pss_encode(&m_hash, hash_alg, s_len, 2047) {
                    Ok(block) => block,
                    Err(e) => {
                        error!("Errore codifica EMSA-PSS: {}", e);
                        return CKR_FUNCTION_FAILED;
                    }
                }
            }
            CKM_SHA1_RSA_PKCS_PSS | CKM_SHA256_RSA_PKCS_PSS | CKM_SHA384_RSA_PKCS_PSS | CKM_SHA512_RSA_PKCS_PSS => {
                let hash_alg = match mechanism {
                    CKM_SHA1_RSA_PKCS_PSS => PssHashAlg::Sha1,
                    CKM_SHA384_RSA_PKCS_PSS => PssHashAlg::Sha384,
                    CKM_SHA512_RSA_PKCS_PSS => PssHashAlg::Sha512,
                    _ => PssHashAlg::Sha256,
                };
                let s_len = pss_params
                    .map(|p| p.sLen as usize)
                    .unwrap_or_else(|| hash_alg.hash_len());
                let m_hash = hash_alg.hash(&data_to_sign);
                match emsa_pss_encode(&m_hash, hash_alg, s_len, 2047) {
                    Ok(block) => block,
                    Err(e) => {
                        error!("Errore codifica EMSA-PSS: {}", e);
                        return CKR_FUNCTION_FAILED;
                    }
                }
            }
            _ => {
                let hash = sha256(&data_to_sign);
                encode_sha256_digest_info(&hash)
            }
        };

        // Connessione fisica alla smart card
        let active = match connect_card_driver() {
            Ok(cd) => cd,
            Err(rv) => return rv,
        };

        let sig = if key_handle == 5 {
            // === FIRMA QUALIFICATA ATe ===
            info!("Esecuzione Firma Qualificata con chiave privata 0x02...");

            // Prendi il PIN Firma (se impostato tramite C_Login context specific) oppure chiedi con prompt GUI/CLI
            let mut pin_firma = match cached_pin_firma {
                Some(p) => p,
                None => match prompt_signature_pin() {
                    Ok(p) => p,
                    Err(e) => {
                        warn!("Firma Qualificata annullata: {}", e);
                        return CKR_CANCEL;
                    }
                },
            };

            let res = active.driver.sign_full(
                &active.conn,
                PinType::SignaturePin,
                &pin_firma,
                cached_pin_carta.as_deref(),
                &digest_info,
            );
            zeroize_string(&mut pin_firma);
            match res {
                Ok(s) => s,
                Err(e) => {
                    error!("Errore durante la Firma Qualificata: {}", e);
                    return CKR_FUNCTION_FAILED;
                }
            }
        } else {
            // === FIRMA AUTENTICAZIONE CNS0 ===
            info!("Esecuzione Firma Autenticazione (CNS0, Mech: 0x{:08X})...", mechanism);
            let pin_carta = match cached_pin_carta {
                Some(p) => p,
                None => match prompt_card_pin() {
                    Ok(p) => {
                        if let Ok(mut tp) = self.token_pin_carta.lock() {
                            *tp = Some(p.clone());
                        }
                        if let Ok(mut map) = self.sessions.lock() {
                            for s in map.values_mut() {
                                s.cached_pin_carta = Some(p.clone());
                                s.state = if (s.flags & CKF_RW_SESSION) != 0 {
                                    CKS_RW_USER_FUNCTIONS
                                } else {
                                    CKS_RO_USER_FUNCTIONS
                                };
                            }
                        }
                        p
                    }
                    Err(e) => {
                        warn!("Firma CNS0 fallita: utente non autenticato con PIN Carta ({})", e);
                        return CKR_USER_NOT_LOGGED_IN;
                    }
                },
            };

            match active.driver.sign_full(
                &active.conn,
                PinType::CardPin,
                &pin_carta,
                None,
                &digest_info,
            ) {
                Ok(s) => s,
                Err(e) => {
                    error!("Errore durante la firma CNS0: {}", e);
                    return CKR_FUNCTION_FAILED;
                }
            }
        };

        unsafe {
            std::ptr::copy_nonoverlapping(sig.as_ptr(), p_signature, sig.len());
            *pul_signature_len = sig.len() as c_ulong;
        }

        info!("C_Sign completato con successo! (Firma RSA: {} byte)", sig.len());
        CKR_OK
    }
}
