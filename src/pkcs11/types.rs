//! Definizione dei tipi, costanti e strutture conformi a OASIS PKCS#11 v2.40 (Cryptoki).
#![allow(non_camel_case_types, non_snake_case)]

use std::ffi::{c_uchar, c_ulong, c_void};

pub type CK_RV = c_ulong;
pub type CK_SLOT_ID = c_ulong;
pub type CK_SESSION_HANDLE = c_ulong;
pub type CK_OBJECT_HANDLE = c_ulong;
pub type CK_FLAGS = c_ulong;
pub type CK_STATE = c_ulong;
pub type CK_USER_TYPE = c_ulong;
pub type CK_OBJECT_CLASS = c_ulong;
pub type CK_KEY_TYPE = c_ulong;
pub type CK_CERTIFICATE_TYPE = c_ulong;
pub type CK_ATTRIBUTE_TYPE = c_ulong;
pub type CK_MECHANISM_TYPE = c_ulong;

// --- Return Values (CKR_*) ---
pub const CKR_OK: CK_RV = 0x00000000;
pub const CKR_CANCEL: CK_RV = 0x00000001;
pub const CKR_HOST_MEMORY: CK_RV = 0x00000002;
pub const CKR_SLOT_ID_INVALID: CK_RV = 0x00000003;
pub const CKR_GENERAL_ERROR: CK_RV = 0x00000005;
pub const CKR_FUNCTION_FAILED: CK_RV = 0x00000006;
pub const CKR_ARGUMENTS_BAD: CK_RV = 0x00000007;
pub const CKR_NO_EVENT: CK_RV = 0x00000008;
pub const CKR_DATA_LEN_RANGE: CK_RV = 0x00000021;
pub const CKR_DEVICE_ERROR: CK_RV = 0x00000030;
pub const CKR_DEVICE_MEMORY: CK_RV = 0x00000031;
pub const CKR_KEY_HANDLE_INVALID: CK_RV = 0x00000060;
pub const CKR_KEY_SIZE_RANGE: CK_RV = 0x00000062;
pub const CKR_KEY_TYPE_INCONSISTENT: CK_RV = 0x00000063;
pub const CKR_MECHANISM_INVALID: CK_RV = 0x00000070;
pub const CKR_MECHANISM_PARAM_INVALID: CK_RV = 0x00000071;
pub const CKR_OBJECT_HANDLE_INVALID: CK_RV = 0x00000082;
pub const CKR_OPERATION_ACTIVE: CK_RV = 0x00000090;
pub const CKR_OPERATION_NOT_INITIALIZED: CK_RV = 0x00000091;
pub const CKR_PIN_INCORRECT: CK_RV = 0x000000A0;
pub const CKR_PIN_INVALID: CK_RV = 0x000000A1;
pub const CKR_PIN_LEN_RANGE: CK_RV = 0x000000A2;
pub const CKR_PIN_EXPIRED: CK_RV = 0x000000A3;
pub const CKR_PIN_LOCKED: CK_RV = 0x000000A4;
pub const CKR_SESSION_CLOSED: CK_RV = 0x000000B0;
pub const CKR_SESSION_COUNT: CK_RV = 0x000000B1;
pub const CKR_SESSION_HANDLE_INVALID: CK_RV = 0x000000B3;
pub const CKR_SESSION_READ_ONLY: CK_RV = 0x000000B5;
pub const CKR_SESSION_EXISTS: CK_RV = 0x000000B6;
pub const CKR_SESSION_READ_ONLY_EXISTS: CK_RV = 0x000000B7;
pub const CKR_SESSION_READ_WRITE_SO_EXISTS: CK_RV = 0x000000B8;
pub const CKR_SIGNATURE_INVALID: CK_RV = 0x000000C0;
pub const CKR_SIGNATURE_LEN_RANGE: CK_RV = 0x000000C1;
pub const CKR_TEMPLATE_INCOMPLETE: CK_RV = 0x000000D0;
pub const CKR_TEMPLATE_INCONSISTENT: CK_RV = 0x000000D1;
pub const CKR_TOKEN_NOT_PRESENT: CK_RV = 0x000000E0;
pub const CKR_TOKEN_NOT_RECOGNIZED: CK_RV = 0x000000E1;
pub const CKR_TOKEN_WRITE_PROTECTED: CK_RV = 0x000000E2;
pub const CKR_USER_NOT_LOGGED_IN: CK_RV = 0x00000101;
pub const CKR_USER_ALREADY_LOGGED_IN: CK_RV = 0x00000100;
pub const CKR_USER_ANOTHER_ALREADY_LOGGED_IN: CK_RV = 0x00000102;
pub const CKR_USER_TYPE_INVALID: CK_RV = 0x00000104;
pub const CKR_ATTRIBUTE_TYPE_INVALID: CK_RV = 0x00000012;
pub const CKR_ACTION_PROHIBITED: CK_RV = 0x0000001B;
pub const CKR_FUNCTION_NOT_SUPPORTED: CK_RV = 0x00000054;
pub const CKR_BUFFER_TOO_SMALL: CK_RV = 0x00000150;
pub const CKR_CRYPTOKI_NOT_INITIALIZED: CK_RV = 0x00000190;
pub const CKR_CRYPTOKI_ALREADY_INITIALIZED: CK_RV = 0x00000191;

pub const CK_TRUE: c_uchar = 1;
pub const CK_FALSE: c_uchar = 0;

// --- User Types (CKU_*) ---
pub const CKU_SO: CK_USER_TYPE = 0;
pub const CKU_USER: CK_USER_TYPE = 1;
pub const CKU_CONTEXT_SPECIFIC: CK_USER_TYPE = 2;

// --- Session States (CKS_*) ---
pub const CKS_RO_PUBLIC_SESSION: CK_STATE = 0;
pub const CKS_RO_USER_FUNCTIONS: CK_STATE = 1;
pub const CKS_RW_PUBLIC_SESSION: CK_STATE = 2;
pub const CKS_RW_USER_FUNCTIONS: CK_STATE = 3;
pub const CKS_RW_SO_FUNCTIONS: CK_STATE = 4;

// --- Object Classes (CKO_*) ---
pub const CKO_DATA: CK_OBJECT_CLASS = 0x00000000;
pub const CKO_CERTIFICATE: CK_OBJECT_CLASS = 0x00000001;
pub const CKO_PUBLIC_KEY: CK_OBJECT_CLASS = 0x00000002;
pub const CKO_PRIVATE_KEY: CK_OBJECT_CLASS = 0x00000003;
pub const CKO_SECRET_KEY: CK_OBJECT_CLASS = 0x00000004;

// --- Key Types (CKK_*) ---
pub const CKK_RSA: CK_KEY_TYPE = 0x00000000;
pub const CKK_DSA: CK_KEY_TYPE = 0x00000001;
pub const CKK_EC: CK_KEY_TYPE = 0x00000003;

// --- Certificate Types (CKC_*) ---
pub const CKC_X_509: CK_CERTIFICATE_TYPE = 0x00000000;

// --- Mechanisms (CKM_*) ---
pub const CKM_RSA_PKCS_KEY_PAIR_GEN: CK_MECHANISM_TYPE = 0x00000000;
pub const CKM_RSA_PKCS: CK_MECHANISM_TYPE = 0x00000001;
pub const CKM_RSA_9796: CK_MECHANISM_TYPE = 0x00000002;
pub const CKM_RSA_X_509: CK_MECHANISM_TYPE = 0x00000003;
pub const CKM_MD5_RSA_PKCS: CK_MECHANISM_TYPE = 0x00000005;
pub const CKM_SHA1_RSA_PKCS: CK_MECHANISM_TYPE = 0x00000006;
pub const CKM_RSA_PKCS_PSS: CK_MECHANISM_TYPE = 0x0000000D;
pub const CKM_SHA1_RSA_PKCS_PSS: CK_MECHANISM_TYPE = 0x0000000E;
pub const CKM_SHA256_RSA_PKCS: CK_MECHANISM_TYPE = 0x00000040;
pub const CKM_SHA384_RSA_PKCS: CK_MECHANISM_TYPE = 0x00000041;
pub const CKM_SHA512_RSA_PKCS: CK_MECHANISM_TYPE = 0x00000042;
pub const CKM_SHA256_RSA_PKCS_PSS: CK_MECHANISM_TYPE = 0x00000043;
pub const CKM_SHA384_RSA_PKCS_PSS: CK_MECHANISM_TYPE = 0x00000044;
pub const CKM_SHA512_RSA_PKCS_PSS: CK_MECHANISM_TYPE = 0x00000045;
pub const CKM_SHA_1: CK_MECHANISM_TYPE = 0x00000220;
pub const CKM_SHA256: CK_MECHANISM_TYPE = 0x00000250;
pub const CKM_SHA384: CK_MECHANISM_TYPE = 0x00000260;
pub const CKM_SHA512: CK_MECHANISM_TYPE = 0x00000270;

// --- MGF1 Constants (CKG_*) ---
pub const CKG_MGF1_SHA1: c_ulong = 0x00000001;
pub const CKG_MGF1_SHA256: c_ulong = 0x00000002;
pub const CKG_MGF1_SHA384: c_ulong = 0x00000003;
pub const CKG_MGF1_SHA512: c_ulong = 0x00000004;

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CK_RSA_PKCS_PSS_PARAMS {
    pub hashAlg: CK_MECHANISM_TYPE,
    pub mgf: c_ulong,
    pub sLen: c_ulong,
}

// --- Attributes (CKA_*) ---
pub const CKA_CLASS: CK_ATTRIBUTE_TYPE = 0x00000000;
pub const CKA_TOKEN: CK_ATTRIBUTE_TYPE = 0x00000001;
pub const CKA_PRIVATE: CK_ATTRIBUTE_TYPE = 0x00000002;
pub const CKA_LABEL: CK_ATTRIBUTE_TYPE = 0x00000003;
pub const CKA_APPLICATION: CK_ATTRIBUTE_TYPE = 0x00000010;
pub const CKA_VALUE: CK_ATTRIBUTE_TYPE = 0x00000011;
pub const CKA_OBJECT_ID: CK_ATTRIBUTE_TYPE = 0x00000012;
pub const CKA_CERTIFICATE_TYPE: CK_ATTRIBUTE_TYPE = 0x00000080;
pub const CKA_ISSUER: CK_ATTRIBUTE_TYPE = 0x00000081;
pub const CKA_SERIAL_NUMBER: CK_ATTRIBUTE_TYPE = 0x00000082;
pub const CKA_KEY_TYPE: CK_ATTRIBUTE_TYPE = 0x00000100;
pub const CKA_SUBJECT: CK_ATTRIBUTE_TYPE = 0x00000101;
pub const CKA_ID: CK_ATTRIBUTE_TYPE = 0x00000102;
pub const CKA_SENSITIVE: CK_ATTRIBUTE_TYPE = 0x00000103;
pub const CKA_ENCRYPT: CK_ATTRIBUTE_TYPE = 0x00000104;
pub const CKA_DECRYPT: CK_ATTRIBUTE_TYPE = 0x00000105;
pub const CKA_WRAP: CK_ATTRIBUTE_TYPE = 0x00000106;
pub const CKA_UNWRAP: CK_ATTRIBUTE_TYPE = 0x00000107;
pub const CKA_SIGN: CK_ATTRIBUTE_TYPE = 0x00000108;
pub const CKA_SIGN_RECOVER: CK_ATTRIBUTE_TYPE = 0x00000109;
pub const CKA_VERIFY: CK_ATTRIBUTE_TYPE = 0x0000010A;
pub const CKA_VERIFY_RECOVER: CK_ATTRIBUTE_TYPE = 0x0000010B;
pub const CKA_DERIVE: CK_ATTRIBUTE_TYPE = 0x0000010C;
pub const CKA_START_DATE: CK_ATTRIBUTE_TYPE = 0x00000110;
pub const CKA_END_DATE: CK_ATTRIBUTE_TYPE = 0x00000111;
pub const CKA_MODULUS: CK_ATTRIBUTE_TYPE = 0x00000120;
pub const CKA_MODULUS_BITS: CK_ATTRIBUTE_TYPE = 0x00000121;
pub const CKA_PUBLIC_EXPONENT: CK_ATTRIBUTE_TYPE = 0x00000122;
pub const CKA_LOCAL: CK_ATTRIBUTE_TYPE = 0x00000163;
pub const CKA_EXTRACTABLE: CK_ATTRIBUTE_TYPE = 0x00000162;
pub const CKA_ALWAYS_SENSITIVE: CK_ATTRIBUTE_TYPE = 0x00000165;
pub const CKA_NEVER_EXTRACTABLE: CK_ATTRIBUTE_TYPE = 0x00000164;
pub const CKA_MODIFIABLE: CK_ATTRIBUTE_TYPE = 0x00000170;
pub const CKA_ALWAYS_AUTHENTICATE: CK_ATTRIBUTE_TYPE = 0x00000202;

// --- Flags ---
pub const CKF_DONT_BLOCK: CK_FLAGS = 0x00000001;
pub const CKF_TOKEN_PRESENT: CK_FLAGS = 0x00000001;
pub const CKF_REMOVABLE_DEVICE: CK_FLAGS = 0x00000002;
pub const CKF_HW_SLOT: CK_FLAGS = 0x00000004;

pub const CKF_RNG: CK_FLAGS = 0x00000001;
pub const CKF_WRITE_PROTECTED: CK_FLAGS = 0x00000002;
pub const CKF_LOGIN_REQUIRED: CK_FLAGS = 0x00000004;
pub const CKF_USER_PIN_INITIALIZED: CK_FLAGS = 0x00000008;
pub const CKF_RESTORE_KEY_NOT_NEEDED: CK_FLAGS = 0x00000020;
pub const CKF_CLOCK_ON_TOKEN: CK_FLAGS = 0x00000040;
pub const CKF_PROTECTED_AUTHENTICATION_PATH: CK_FLAGS = 0x00000100;
pub const CKF_DUAL_CRYPTO_OPERATIONS: CK_FLAGS = 0x00000200;
pub const CKF_TOKEN_INITIALIZED: CK_FLAGS = 0x00000400;

pub const CKF_RW_SESSION: CK_FLAGS = 0x00000002;
pub const CKF_SERIAL_SESSION: CK_FLAGS = 0x00000004;

pub const CKF_HW: CK_FLAGS = 0x00000001;
pub const CKF_ENCRYPT: CK_FLAGS = 0x00000100;
pub const CKF_DECRYPT: CK_FLAGS = 0x00000200;
pub const CKF_DIGEST: CK_FLAGS = 0x00000400;
pub const CKF_SIGN: CK_FLAGS = 0x00000800;
pub const CKF_SIGN_RECOVER: CK_FLAGS = 0x00001000;
pub const CKF_VERIFY: CK_FLAGS = 0x00002000;
pub const CKF_VERIFY_RECOVER: CK_FLAGS = 0x00004000;

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CK_MECHANISM_INFO {
    pub ulMinKeySize: c_ulong,
    pub ulMaxKeySize: c_ulong,
    pub flags: CK_FLAGS,
}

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
#[derive(Debug, Copy, Clone)]
pub struct CK_ATTRIBUTE {
    pub type_: CK_ATTRIBUTE_TYPE,
    pub pValue: *mut c_void,
    pub ulValueLen: c_ulong,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CK_MECHANISM {
    pub mechanism: CK_MECHANISM_TYPE,
    pub pParameter: *mut c_void,
    pub ulParameterLen: c_ulong,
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
    pub C_GetMechanismList: unsafe extern "C" fn(slotID: CK_SLOT_ID, pMechanismList: *mut CK_MECHANISM_TYPE, pulCount: *mut c_ulong) -> CK_RV,
    pub C_GetMechanismInfo: unsafe extern "C" fn(slotID: CK_SLOT_ID, type_: CK_MECHANISM_TYPE, pInfo: *mut c_void) -> CK_RV,
    pub C_InitToken: unsafe extern "C" fn(slotID: CK_SLOT_ID, pPin: *mut c_uchar, ulPinLen: c_ulong, pLabel: *mut c_uchar) -> CK_RV,
    pub C_InitPIN: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pPin: *mut c_uchar, ulPinLen: c_ulong) -> CK_RV,
    pub C_SetPIN: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pOldPin: *mut c_uchar, ulOldLen: c_ulong, pNewPin: *mut c_uchar, ulNewLen: c_ulong) -> CK_RV,
    pub C_OpenSession: unsafe extern "C" fn(slotID: CK_SLOT_ID, flags: CK_FLAGS, pApplication: *mut c_void, notify: *mut c_void, phSession: *mut CK_SESSION_HANDLE) -> CK_RV,
    pub C_CloseSession: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE) -> CK_RV,
    pub C_CloseAllSessions: unsafe extern "C" fn(slotID: CK_SLOT_ID) -> CK_RV,
    pub C_GetSessionInfo: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pInfo: *mut CK_SESSION_INFO) -> CK_RV,
    pub C_GetOperationState: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pOperationState: *mut c_uchar, pulOperationStateLen: *mut c_ulong) -> CK_RV,
    pub C_SetOperationState: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pOperationState: *mut c_uchar, ulOperationStateLen: c_ulong, hEncryptionKey: CK_OBJECT_HANDLE, hAuthenticationKey: CK_OBJECT_HANDLE) -> CK_RV,
    pub C_Login: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, userType: CK_USER_TYPE, pPin: *mut c_uchar, ulPinLen: c_ulong) -> CK_RV,
    pub C_Logout: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE) -> CK_RV,
    pub C_CreateObject: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pTemplate: *mut CK_ATTRIBUTE, ulCount: c_ulong, phObject: *mut CK_OBJECT_HANDLE) -> CK_RV,
    pub C_CopyObject: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, hObject: CK_OBJECT_HANDLE, pTemplate: *mut CK_ATTRIBUTE, ulCount: c_ulong, phNewObject: *mut CK_OBJECT_HANDLE) -> CK_RV,
    pub C_DestroyObject: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, hObject: CK_OBJECT_HANDLE) -> CK_RV,
    pub C_GetObjectSize: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, hObject: CK_OBJECT_HANDLE, pulSize: *mut c_ulong) -> CK_RV,
    pub C_GetAttributeValue: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, hObject: CK_OBJECT_HANDLE, pTemplate: *mut CK_ATTRIBUTE, ulCount: c_ulong) -> CK_RV,
    pub C_SetAttributeValue: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, hObject: CK_OBJECT_HANDLE, pTemplate: *mut CK_ATTRIBUTE, ulCount: c_ulong) -> CK_RV,
    pub C_FindObjectsInit: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pTemplate: *mut CK_ATTRIBUTE, ulCount: c_ulong) -> CK_RV,
    pub C_FindObjects: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, phObject: *mut CK_OBJECT_HANDLE, ulMaxObjectCount: c_ulong, pulObjectCount: *mut c_ulong) -> CK_RV,
    pub C_FindObjectsFinal: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE) -> CK_RV,
    pub C_EncryptInit: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, hKey: CK_OBJECT_HANDLE) -> CK_RV,
    pub C_Encrypt: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pData: *mut c_uchar, ulDataLen: c_ulong, pEncryptedData: *mut c_uchar, pulEncryptedDataLen: *mut c_ulong) -> CK_RV,
    pub C_EncryptUpdate: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pPart: *mut c_uchar, ulPartLen: c_ulong, pEncryptedPart: *mut c_uchar, pulEncryptedPartLen: *mut c_ulong) -> CK_RV,
    pub C_EncryptFinal: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pLastEncryptedPart: *mut c_uchar, pulLastEncryptedPartLen: *mut c_ulong) -> CK_RV,
    pub C_DecryptInit: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, hKey: CK_OBJECT_HANDLE) -> CK_RV,
    pub C_Decrypt: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pEncryptedData: *mut c_uchar, ulEncryptedDataLen: c_ulong, pData: *mut c_uchar, pulDataLen: *mut c_ulong) -> CK_RV,
    pub C_DecryptUpdate: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pEncryptedPart: *mut c_uchar, ulEncryptedPartLen: c_ulong, pPart: *mut c_uchar, pulPartLen: *mut c_ulong) -> CK_RV,
    pub C_DecryptFinal: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pLastPart: *mut c_uchar, pulLastPartLen: *mut c_ulong) -> CK_RV,
    pub C_DigestInit: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM) -> CK_RV,
    pub C_Digest: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pData: *mut c_uchar, ulDataLen: c_ulong, pDigest: *mut c_uchar, pulDigestLen: *mut c_ulong) -> CK_RV,
    pub C_DigestUpdate: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pPart: *mut c_uchar, ulPartLen: c_ulong) -> CK_RV,
    pub C_DigestKey: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, hKey: CK_OBJECT_HANDLE) -> CK_RV,
    pub C_DigestFinal: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pDigest: *mut c_uchar, pulDigestLen: *mut c_ulong) -> CK_RV,
    pub C_SignInit: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, hKey: CK_OBJECT_HANDLE) -> CK_RV,
    pub C_Sign: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pData: *mut c_uchar, ulDataLen: c_ulong, pSignature: *mut c_uchar, pulSignatureLen: *mut c_ulong) -> CK_RV,
    pub C_SignUpdate: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pPart: *mut c_uchar, ulPartLen: c_ulong) -> CK_RV,
    pub C_SignFinal: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pSignature: *mut c_uchar, pulSignatureLen: *mut c_ulong) -> CK_RV,
    pub C_SignRecoverInit: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, hKey: CK_OBJECT_HANDLE) -> CK_RV,
    pub C_SignRecover: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pData: *mut c_uchar, ulDataLen: c_ulong, pSignature: *mut c_uchar, pulSignatureLen: *mut c_ulong) -> CK_RV,
    pub C_VerifyInit: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, hKey: CK_OBJECT_HANDLE) -> CK_RV,
    pub C_Verify: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pData: *mut c_uchar, ulDataLen: c_ulong, pSignature: *mut c_uchar, ulSignatureLen: c_ulong) -> CK_RV,
    pub C_VerifyUpdate: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pPart: *mut c_uchar, ulPartLen: c_ulong) -> CK_RV,
    pub C_VerifyFinal: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pSignature: *mut c_uchar, ulSignatureLen: c_ulong) -> CK_RV,
    pub C_VerifyRecoverInit: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, hKey: CK_OBJECT_HANDLE) -> CK_RV,
    pub C_VerifyRecover: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pSignature: *mut c_uchar, ulSignatureLen: c_ulong, pData: *mut c_uchar, pulDataLen: *mut c_ulong) -> CK_RV,
    pub C_DigestEncryptUpdate: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pPart: *mut c_uchar, ulPartLen: c_ulong, pEncryptedPart: *mut c_uchar, pulEncryptedPartLen: *mut c_ulong) -> CK_RV,
    pub C_DecryptDigestUpdate: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pEncryptedPart: *mut c_uchar, ulEncryptedPartLen: c_ulong, pPart: *mut c_uchar, pulPartLen: *mut c_ulong) -> CK_RV,
    pub C_SignEncryptUpdate: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pPart: *mut c_uchar, ulPartLen: c_ulong, pEncryptedPart: *mut c_uchar, pulEncryptedPartLen: *mut c_ulong) -> CK_RV,
    pub C_DecryptVerifyUpdate: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pEncryptedPart: *mut c_uchar, ulEncryptedPartLen: c_ulong, pPart: *mut c_uchar, pulPartLen: *mut c_ulong) -> CK_RV,
    pub C_GenerateKey: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, pTemplate: *mut CK_ATTRIBUTE, ulCount: c_ulong, phKey: *mut CK_OBJECT_HANDLE) -> CK_RV,
    pub C_GenerateKeyPair: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, pPublicKeyTemplate: *mut CK_ATTRIBUTE, ulPublicKeyAttributeCount: c_ulong, pPrivateKeyTemplate: *mut CK_ATTRIBUTE, ulPrivateKeyAttributeCount: c_ulong, phPublicKey: *mut CK_OBJECT_HANDLE, phPrivateKey: *mut CK_OBJECT_HANDLE) -> CK_RV,
    pub C_WrapKey: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, hWrappingKey: CK_OBJECT_HANDLE, hKey: CK_OBJECT_HANDLE, pWrappedKey: *mut c_uchar, pulWrappedKeyLen: *mut c_ulong) -> CK_RV,
    pub C_UnwrapKey: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, hUnwrappingKey: CK_OBJECT_HANDLE, pWrappedKey: *mut c_uchar, ulWrappedKeyLen: c_ulong, pTemplate: *mut CK_ATTRIBUTE, ulAttributeCount: c_ulong, phKey: *mut CK_OBJECT_HANDLE) -> CK_RV,
    pub C_DeriveKey: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pMechanism: *mut CK_MECHANISM, hBaseKey: CK_OBJECT_HANDLE, pTemplate: *mut CK_ATTRIBUTE, ulAttributeCount: c_ulong, phKey: *mut CK_OBJECT_HANDLE) -> CK_RV,
    pub C_SeedRandom: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, pSeed: *mut c_uchar, ulSeedLen: c_ulong) -> CK_RV,
    pub C_GenerateRandom: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE, RandomData: *mut c_uchar, ulRandomLen: c_ulong) -> CK_RV,
    pub C_GetFunctionStatus: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE) -> CK_RV,
    pub C_CancelFunction: unsafe extern "C" fn(hSession: CK_SESSION_HANDLE) -> CK_RV,
    pub C_WaitForSlotEvent: unsafe extern "C" fn(flags: CK_FLAGS, pSlot: *mut CK_SLOT_ID, pReserved: *mut c_void) -> CK_RV,
}

pub fn pad_string(dest: &mut [u8], src: &str) {
    let bytes = src.as_bytes();
    for i in 0..dest.len() {
        if i < bytes.len() {
            dest[i] = bytes[i];
        } else {
            dest[i] = b' ';
        }
    }
}
