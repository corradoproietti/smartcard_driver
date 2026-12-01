//! Modulo PKCS#11 Cryptoki: esportazione simboli C-ABI conformi allo standard OASIS/RSA PKCS#11.
#![allow(non_camel_case_types, non_snake_case, unused_imports, dead_code)]

use std::ffi::{c_char, c_uchar, c_ulong, c_void};
use std::sync::atomic::{AtomicBool, Ordering};

pub type CK_RV = c_ulong;
pub type CK_SLOT_ID = c_ulong;
pub type CK_SESSION_HANDLE = c_ulong;
pub type CK_FLAGS = c_ulong;
pub type CK_STATE = c_ulong;
pub type CK_USER_TYPE = c_ulong;

pub const CKR_OK: CK_RV = 0x00000000;
pub const CKR_CRYPTOKI_NOT_INITIALIZED: CK_RV = 0x00000190;
pub const CKR_CRYPTOKI_ALREADY_INITIALIZED: CK_RV = 0x00000191;
pub const CKR_SLOT_ID_INVALID: CK_RV = 0x00000003;
pub const CKR_TOKEN_NOT_PRESENT: CK_RV = 0x000000E0;
pub const CKR_DEVICE_ERROR: CK_RV = 0x00000030;
pub const CKR_ARGUMENTS_BAD: CK_RV = 0x00000007;
pub const CKR_BUFFER_TOO_SMALL: CK_RV = 0x00000150;
pub const CKR_SESSION_HANDLE_INVALID: CK_RV = 0x00000003;
pub const CKR_PIN_INCORRECT: CK_RV = 0x000000A0;
pub const CKR_PIN_LOCKED: CK_RV = 0x000000A4;
pub const CKR_FUNCTION_FAILED: CK_RV = 0x00000006;

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CK_VERSION {
    pub major: c_uchar,
    pub minor: c_uchar,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CK_INFO {
    pub cryptoki_version: CK_VERSION,
    pub manufacturer_id: [c_uchar; 32],
    pub flags: CK_FLAGS,
    pub library_description: [c_uchar; 32],
    pub library_version: CK_VERSION,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CK_SLOT_INFO {
    pub slot_description: [c_uchar; 64],
    pub manufacturer_id: [c_uchar; 32],
    pub flags: CK_FLAGS,
    pub hardware_version: CK_VERSION,
    pub firmware_version: CK_VERSION,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CK_TOKEN_INFO {
    pub label: [c_uchar; 32],
    pub manufacturer_id: [c_uchar; 32],
    pub model: [c_uchar; 16],
    pub serial_number: [c_uchar; 16],
    pub flags: CK_FLAGS,
    pub max_session_count: c_ulong,
    pub session_count: c_ulong,
    pub max_rw_session_count: c_ulong,
    pub rw_session_count: c_ulong,
    pub max_pin_len: c_ulong,
    pub min_pin_len: c_ulong,
    pub total_public_memory: c_ulong,
    pub free_public_memory: c_ulong,
    pub total_private_memory: c_ulong,
    pub free_private_memory: c_ulong,
    pub hardware_version: CK_VERSION,
    pub firmware_version: CK_VERSION,
    pub utc_time: [c_uchar; 16],
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CK_SESSION_INFO {
    pub slot_id: CK_SLOT_ID,
    pub state: CK_STATE,
    pub flags: CK_FLAGS,
    pub device_error: c_ulong,
}

#[repr(C)]
pub struct CK_FUNCTION_LIST {
    pub version: CK_VERSION,
    pub C_Initialize: unsafe extern "C" fn(pInitArgs: *mut c_void) -> CK_RV,
    pub C_Finalize: unsafe extern "C" fn(pReserved: *mut c_void) -> CK_RV,
    pub C_GetInfo: unsafe extern "C" fn(pInfo: *mut CK_INFO) -> CK_RV,
    pub C_GetFunctionList: unsafe extern "C" fn(ppFunctionList: *mut *const CK_FUNCTION_LIST) -> CK_RV,
    pub C_GetSlotList: unsafe extern "C" fn(tokenPresent: c_uchar, pSlotList: *mut CK_SLOT_ID, pulCount: *mut c_ulong) -> CK_RV,
    pub C_GetSlotInfo: unsafe extern "C" fn(slotID: CK_SLOT_ID, pInfo: *mut CK_SLOT_INFO) -> CK_RV,
    pub C_GetTokenInfo: unsafe extern "C" fn(slotID: CK_SLOT_ID, pInfo: *mut CK_TOKEN_INFO) -> CK_RV,
}

static INITIALIZED: AtomicBool = AtomicBool::new(false);

fn pad_string(dest: &mut [u8], src: &str) {
    let bytes = src.as_bytes();
    for i in 0..dest.len() {
        if i < bytes.len() {
            dest[i] = bytes[i];
        } else {
            dest[i] = b' ';
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Initialize(_p_init_args: *mut c_void) -> CK_RV {
    if INITIALIZED.swap(true, Ordering::SeqCst) {
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Finalize(_p_reserved: *mut c_void) -> CK_RV {
    if !INITIALIZED.swap(false, Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInfo(p_info: *mut CK_INFO) -> CK_RV {
    if p_info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let info = unsafe { &mut *p_info };
    info.cryptoki_version = CK_VERSION { major: 2, minor: 40 };
    pad_string(&mut info.manufacturer_id, "ATe SmartCard / Rust Driver");
    info.flags = 0;
    pad_string(&mut info.library_description, "Rust Smart Card PKCS#11 Module");
    info.library_version = CK_VERSION { major: 2, minor: 0 };
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotList(
    _token_present: c_uchar,
    p_slot_list: *mut CK_SLOT_ID,
    pul_count: *mut c_ulong,
) -> CK_RV {
    if pul_count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    let mgr = match crate::manager::SmartCardManager::new() {
        Ok(m) => m,
        Err(_) => return CKR_DEVICE_ERROR,
    };

    let readers = mgr.list_readers().unwrap_or_default();
    let count = readers.len() as c_ulong;

    if p_slot_list.is_null() {
        unsafe {
            *pul_count = count;
        }
        return CKR_OK;
    }

    unsafe {
        if *pul_count < count {
            *pul_count = count;
            return CKR_BUFFER_TOO_SMALL;
        }

        for i in 0..count as usize {
            *p_slot_list.add(i) = i as CK_SLOT_ID;
        }
        *pul_count = count;
    }
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotInfo(slot_id: CK_SLOT_ID, p_info: *mut CK_SLOT_INFO) -> CK_RV {
    if p_info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mgr = match crate::manager::SmartCardManager::new() {
        Ok(m) => m,
        Err(_) => return CKR_DEVICE_ERROR,
    };
    let readers = mgr.list_readers().unwrap_or_default();
    if (slot_id as usize) >= readers.len() {
        return CKR_SLOT_ID_INVALID;
    }

    let reader_name = &readers[slot_id as usize];
    let info = unsafe { &mut *p_info };
    pad_string(&mut info.slot_description, reader_name);
    pad_string(&mut info.manufacturer_id, "PC/SC Lite");
    info.flags = 0x00000001 | 0x00000004; // CKF_TOKEN_PRESENT | CKF_HW_SLOT
    info.hardware_version = CK_VERSION { major: 1, minor: 0 };
    info.firmware_version = CK_VERSION { major: 1, minor: 0 };
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetTokenInfo(_slot_id: CK_SLOT_ID, p_info: *mut CK_TOKEN_INFO) -> CK_RV {
    if p_info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    let mgr = match crate::manager::SmartCardManager::new() {
        Ok(m) => m,
        Err(_) => return CKR_DEVICE_ERROR,
    };

    let card_info = match mgr.read_full_card_info() {
        Ok(info) => info,
        Err(_) => return CKR_TOKEN_NOT_PRESENT,
    };

    let info = unsafe { &mut *p_info };
    pad_string(&mut info.label, &card_info.serial_number);
    pad_string(&mut info.manufacturer_id, "IPZS / ATe SmartCard");
    pad_string(&mut info.model, card_info.model.pkcs11_model());
    pad_string(&mut info.serial_number, &card_info.serial_number);
    info.flags = 0x00000001 | 0x00000400 | 0x00000004;
    info.max_pin_len = 8;
    info.min_pin_len = 5;
    info.hardware_version = CK_VERSION { major: 9, minor: 0 };
    info.firmware_version = CK_VERSION { major: 1, minor: 0 };
    CKR_OK
}

static FUNCTION_LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION { major: 2, minor: 40 },
    C_Initialize,
    C_Finalize,
    C_GetInfo,
    C_GetFunctionList,
    C_GetSlotList,
    C_GetSlotInfo,
    C_GetTokenInfo,
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(pp_function_list: *mut *const CK_FUNCTION_LIST) -> CK_RV {
    if pp_function_list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    unsafe {
        *pp_function_list = &FUNCTION_LIST;
    }
    CKR_OK
}
