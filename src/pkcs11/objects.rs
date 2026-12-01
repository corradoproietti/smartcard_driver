//! Gestione degli oggetti PKCS#11 (Certificati, Chiavi Pubbliche/Private, Dati CNS).

use std::collections::HashMap;
use std::ffi::c_ulong;
use std::ptr;
use log::debug;

use super::types::*;
use crate::crypto::asn1::ParsedCertificate;

#[derive(Debug, Clone)]
pub struct P11Object {
    pub handle: CK_OBJECT_HANDLE,
    pub class: CK_OBJECT_CLASS,
    pub is_private: bool,
    pub attributes: HashMap<CK_ATTRIBUTE_TYPE, Vec<u8>>,
}

impl P11Object {
    pub fn new(handle: CK_OBJECT_HANDLE, class: CK_OBJECT_CLASS, is_private: bool) -> Self {
        let mut obj = Self {
            handle,
            class,
            is_private,
            attributes: HashMap::new(),
        };
        obj.set_ulong(CKA_CLASS, class);
        let true_val = [1u8];
        let false_val = [0u8];
        obj.set_raw(CKA_TOKEN, true_val.to_vec());
        obj.set_raw(CKA_PRIVATE, if is_private { true_val.to_vec() } else { false_val.to_vec() });
        obj.set_raw(CKA_MODIFIABLE, false_val.to_vec());
        obj
    }

    pub fn set_ulong(&mut self, attr: CK_ATTRIBUTE_TYPE, val: c_ulong) {
        self.attributes.insert(attr, val.to_ne_bytes().to_vec());
    }

    pub fn set_raw(&mut self, attr: CK_ATTRIBUTE_TYPE, val: Vec<u8>) {
        self.attributes.insert(attr, val);
    }

    pub fn set_str(&mut self, attr: CK_ATTRIBUTE_TYPE, val: &str) {
        self.attributes.insert(attr, val.as_bytes().to_vec());
    }

    pub fn matches_template(&self, template: &[CK_ATTRIBUTE], logged_in: bool) -> bool {
        // Se l'oggetto è privato e l'utente non ha eseguito il login, non deve essere visibile
        if self.is_private && !logged_in {
            return false;
        }

        for attr in template {
            match self.attributes.get(&attr.type_) {
                Some(val) => {
                    if !attr.pValue.is_null() && attr.ulValueLen > 0 {
                        let tmpl_slice = unsafe {
                            std::slice::from_raw_parts(attr.pValue as *const u8, attr.ulValueLen as usize)
                        };
                        if val.as_slice() != tmpl_slice {
                            return false;
                        }
                    }
                }
                None => return false,
            }
        }
        true
    }
}

pub struct ObjectStore {
    objects: HashMap<CK_OBJECT_HANDLE, P11Object>,
}

impl ObjectStore {
    pub fn new() -> Self {
        Self {
            objects: HashMap::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    pub fn clear(&mut self) {
        self.objects.clear();
    }

    pub fn populate_from_certificates(
        &mut self,
        cert_firma_opt: Option<&ParsedCertificate>,
        cert_cns_opt: Option<&ParsedCertificate>,
        pdata_summary: Option<String>,
    ) {
        self.objects.clear();
        let true_val = vec![1u8];
        let false_val = vec![0u8];

        // 1. Oggetti Firma Qualificata (Certificato, Chiave Pubblica, Chiave Privata)
        if let Some(cert) = cert_firma_opt {
            let label = "Firma Qualificata";
            let cert_handle = 1;
            let pub_handle = 3;
            let priv_handle = 5;

            // Certificato CKO_CERTIFICATE
            let mut obj_cert = P11Object::new(cert_handle, CKO_CERTIFICATE, false);
            obj_cert.set_str(CKA_LABEL, label);
            obj_cert.set_str(CKA_ID, label);
            obj_cert.set_ulong(CKA_CERTIFICATE_TYPE, CKC_X_509);
            obj_cert.set_raw(CKA_VALUE, cert.raw.clone());
            obj_cert.set_raw(CKA_ISSUER, cert.issuer_der.clone());
            obj_cert.set_raw(CKA_SERIAL_NUMBER, cert.serial_number.clone());
            obj_cert.set_raw(CKA_SUBJECT, cert.subject_der.clone());
            self.objects.insert(cert_handle, obj_cert);

            // Chiave Pubblica CKO_PUBLIC_KEY
            let mut obj_pub = P11Object::new(pub_handle, CKO_PUBLIC_KEY, false);
            obj_pub.set_str(CKA_LABEL, label);
            obj_pub.set_str(CKA_ID, label);
            obj_pub.set_ulong(CKA_KEY_TYPE, CKK_RSA);
            obj_pub.set_raw(CKA_MODULUS, cert.modulus.clone());
            obj_pub.set_ulong(CKA_MODULUS_BITS, (cert.modulus.len() * 8) as c_ulong);
            obj_pub.set_raw(CKA_PUBLIC_EXPONENT, cert.exponent.clone());
            obj_pub.set_raw(CKA_ENCRYPT, true_val.clone());
            obj_pub.set_raw(CKA_VERIFY, true_val.clone());
            obj_pub.set_raw(CKA_VERIFY_RECOVER, true_val.clone());
            obj_pub.set_raw(CKA_WRAP, false_val.clone());
            obj_pub.set_raw(CKA_DERIVE, false_val.clone());
            obj_pub.set_raw(CKA_LOCAL, true_val.clone());
            self.objects.insert(pub_handle, obj_pub);

            // Chiave Privata CKO_PRIVATE_KEY
            let mut obj_priv = P11Object::new(priv_handle, CKO_PRIVATE_KEY, true);
            obj_priv.set_str(CKA_LABEL, label);
            obj_priv.set_str(CKA_ID, label);
            obj_priv.set_ulong(CKA_KEY_TYPE, CKK_RSA);
            obj_priv.set_raw(CKA_SUBJECT, cert.subject_der.clone());
            obj_priv.set_raw(CKA_MODULUS, cert.modulus.clone());
            obj_priv.set_ulong(CKA_MODULUS_BITS, (cert.modulus.len() * 8) as c_ulong);
            obj_priv.set_raw(CKA_PUBLIC_EXPONENT, cert.exponent.clone());
            obj_priv.set_raw(CKA_SIGN, true_val.clone());
            obj_priv.set_raw(CKA_SIGN_RECOVER, true_val.clone());
            obj_priv.set_raw(CKA_DECRYPT, true_val.clone());
            obj_priv.set_raw(CKA_UNWRAP, false_val.clone());
            obj_priv.set_raw(CKA_DERIVE, false_val.clone());
            obj_priv.set_raw(CKA_SENSITIVE, true_val.clone());
            obj_priv.set_raw(CKA_ALWAYS_SENSITIVE, true_val.clone());
            obj_priv.set_raw(CKA_EXTRACTABLE, false_val.clone());
            obj_priv.set_raw(CKA_NEVER_EXTRACTABLE, true_val.clone());
            obj_priv.set_raw(CKA_ALWAYS_AUTHENTICATE, true_val.clone());
            obj_priv.set_raw(CKA_LOCAL, true_val.clone());
            self.objects.insert(priv_handle, obj_priv);
        }

        // 2. Oggetti Autenticazione CNS0 (Certificato, Chiave Pubblica, Chiave Privata)
        if let Some(cert) = cert_cns_opt {
            let label = "CNS0";
            let cert_handle = 2;
            let pub_handle = 4;
            let priv_handle = 6;

            // Certificato CKO_CERTIFICATE
            let mut obj_cert = P11Object::new(cert_handle, CKO_CERTIFICATE, false);
            obj_cert.set_str(CKA_LABEL, label);
            obj_cert.set_str(CKA_ID, label);
            obj_cert.set_ulong(CKA_CERTIFICATE_TYPE, CKC_X_509);
            obj_cert.set_raw(CKA_VALUE, cert.raw.clone());
            obj_cert.set_raw(CKA_ISSUER, cert.issuer_der.clone());
            obj_cert.set_raw(CKA_SERIAL_NUMBER, cert.serial_number.clone());
            obj_cert.set_raw(CKA_SUBJECT, cert.subject_der.clone());
            self.objects.insert(cert_handle, obj_cert);

            // Chiave Pubblica CKO_PUBLIC_KEY
            let mut obj_pub = P11Object::new(pub_handle, CKO_PUBLIC_KEY, false);
            obj_pub.set_str(CKA_LABEL, label);
            obj_pub.set_str(CKA_ID, label);
            obj_pub.set_ulong(CKA_KEY_TYPE, CKK_RSA);
            obj_pub.set_raw(CKA_MODULUS, cert.modulus.clone());
            obj_pub.set_ulong(CKA_MODULUS_BITS, (cert.modulus.len() * 8) as c_ulong);
            obj_pub.set_raw(CKA_PUBLIC_EXPONENT, cert.exponent.clone());
            obj_pub.set_raw(CKA_ENCRYPT, true_val.clone());
            obj_pub.set_raw(CKA_VERIFY, true_val.clone());
            obj_pub.set_raw(CKA_VERIFY_RECOVER, true_val.clone());
            obj_pub.set_raw(CKA_WRAP, false_val.clone());
            obj_pub.set_raw(CKA_DERIVE, false_val.clone());
            obj_pub.set_raw(CKA_LOCAL, true_val.clone());
            self.objects.insert(pub_handle, obj_pub);

            // Chiave Privata CKO_PRIVATE_KEY
            let mut obj_priv = P11Object::new(priv_handle, CKO_PRIVATE_KEY, true);
            obj_priv.set_str(CKA_LABEL, label);
            obj_priv.set_str(CKA_ID, label);
            obj_priv.set_ulong(CKA_KEY_TYPE, CKK_RSA);
            obj_priv.set_raw(CKA_SUBJECT, cert.subject_der.clone());
            obj_priv.set_raw(CKA_MODULUS, cert.modulus.clone());
            obj_priv.set_ulong(CKA_MODULUS_BITS, (cert.modulus.len() * 8) as c_ulong);
            obj_priv.set_raw(CKA_PUBLIC_EXPONENT, cert.exponent.clone());
            obj_priv.set_raw(CKA_SIGN, true_val.clone());
            obj_priv.set_raw(CKA_SIGN_RECOVER, true_val.clone());
            obj_priv.set_raw(CKA_DECRYPT, true_val.clone());
            obj_priv.set_raw(CKA_UNWRAP, false_val.clone());
            obj_priv.set_raw(CKA_DERIVE, false_val.clone());
            obj_priv.set_raw(CKA_SENSITIVE, true_val.clone());
            obj_priv.set_raw(CKA_ALWAYS_SENSITIVE, true_val.clone());
            obj_priv.set_raw(CKA_EXTRACTABLE, false_val.clone());
            obj_priv.set_raw(CKA_NEVER_EXTRACTABLE, true_val.clone());
            obj_priv.set_raw(CKA_ALWAYS_AUTHENTICATE, false_val.clone());
            obj_priv.set_raw(CKA_LOCAL, true_val.clone());
            self.objects.insert(priv_handle, obj_priv);
        }

        // 3. Oggetto CKO_DATA (Dati Personali)
        if let Some(pdata) = pdata_summary {
            self.insert_data_object(7, "PDATA", pdata.into_bytes());
        }
    }

    pub fn insert_data_object(&mut self, handle: CK_OBJECT_HANDLE, label: &str, value: Vec<u8>) {
        let mut obj_data = P11Object::new(handle, CKO_DATA, false);
        obj_data.set_str(CKA_LABEL, label);
        obj_data.set_str(CKA_APPLICATION, "CNS");
        obj_data.set_raw(CKA_VALUE, value);
        self.objects.insert(handle, obj_data);
    }

    pub fn find_objects(&self, template: &[CK_ATTRIBUTE], logged_in: bool) -> Vec<CK_OBJECT_HANDLE> {
        let mut matching = Vec::new();
        for (handle, obj) in &self.objects {
            if obj.matches_template(template, logged_in) {
                matching.push(*handle);
            }
        }
        matching.sort();
        matching
    }

    pub fn get_attribute_value(
        &self,
        handle: CK_OBJECT_HANDLE,
        template: &mut [CK_ATTRIBUTE],
    ) -> CK_RV {
        let obj = match self.objects.get(&handle) {
            Some(o) => o,
            None => return CKR_OBJECT_HANDLE_INVALID,
        };

        let mut result = CKR_OK;

        for attr in template.iter_mut() {
            match obj.attributes.get(&attr.type_) {
                Some(val) => {
                    if attr.pValue.is_null() {
                        attr.ulValueLen = val.len() as c_ulong;
                    } else if attr.ulValueLen < (val.len() as c_ulong) {
                        attr.ulValueLen = val.len() as c_ulong;
                        result = CKR_BUFFER_TOO_SMALL;
                    } else {
                        unsafe {
                            ptr::copy_nonoverlapping(val.as_ptr(), attr.pValue as *mut u8, val.len());
                        }
                        attr.ulValueLen = val.len() as c_ulong;
                    }
                }
                None => {
                    debug!("Attributo 0x{:08X} non trovato per oggetto {}", attr.type_, handle);
                    attr.ulValueLen = !0;
                    result = CKR_ATTRIBUTE_TYPE_INVALID;
                }
            }
        }

        result
    }
}
