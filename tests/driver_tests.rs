use smartcard_driver::apdu::{CommandApdu, StatusWord};
use smartcard_driver::card::{detect_card_model, CardModel};
use smartcard_driver::cns::{PersonalData, PersonalDataExtra, PersonalDataVar};
use smartcard_driver::crypto::asn1::ParsedCertificate;
use smartcard_driver::pkcs11::objects::ObjectStore;
use smartcard_driver::pkcs11::types::*;
use smartcard_driver::pkcs11::{
    C_Digest, C_DigestInit, C_Finalize, C_GenerateRandom, C_GetFunctionList, C_GetInfo,
    C_GetMechanismList, C_Initialize, C_WaitForSlotEvent,
};

#[test]
fn test_apdu_serialization() {
    let select_mf = CommandApdu::select_relative_file(0x3F00);
    assert_eq!(select_mf.to_bytes(), vec![0x00, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00]);

    let select_path = CommandApdu::select_path_from_mf(&[0x11, 0x00, 0x11, 0x02]);
    assert_eq!(select_path.to_bytes(), vec![0x00, 0xA4, 0x08, 0x00, 0x04, 0x11, 0x00, 0x11, 0x02]);

    let read_binary = CommandApdu::read_binary(0x0100, 0xF0);
    assert_eq!(read_binary.to_bytes(), vec![0x00, 0xB0, 0x01, 0x00, 0xF0]);
}

#[test]
fn test_status_word_parsing() {
    let sw_ok = StatusWord(0x9000);
    assert!(sw_ok.is_success());

    let sw_retry_3 = StatusWord(0x63C3);
    assert_eq!(sw_retry_3.pin_retries_remaining(), Some(3));

    let sw_retry_1 = StatusWord(0x63C1);
    assert_eq!(sw_retry_1.pin_retries_remaining(), Some(1));

    let sw_blocked = StatusWord(0x6983);
    assert!(sw_blocked.is_pin_blocked());

    let sw_not_found = StatusWord(0x6A82);
    assert!(sw_not_found.is_file_not_found());
}

#[test]
fn test_atr_card_model_detection() {
    // Oberthur / IDEMIA COSMO v9
    let atr_idemia = [
        0x3B, 0xFF, 0x18, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x45, 0x00, 0x6B, 0x05, 0x05,
        0x91, 0x20, 0x01, 0xF1, 0x01, 0x43, 0x4E, 0x53, 0x10, 0x31, 0x80, 0x38,
    ];
    assert_eq!(detect_card_model(&atr_idemia), CardModel::AteOberthurCosmo);

    // Incard CMD-2
    let atr_cmd2 = [
        0x3B, 0xFF, 0x18, 0x00, 0xFF, 0x81, 0x31, 0xFE, 0x55, 0x00, 0x6B, 0x02, 0x09,
        0x13, 0x01, 0x01, 0x11, 0x01, 0x43, 0x4E, 0x53, 0x11, 0x31, 0x80, 0x9E,
    ];
    assert_eq!(detect_card_model(&atr_cmd2), CardModel::IncardCmd2);

    // Incard CMCC
    let atr_cmcc = [
        0x3B, 0xFF, 0x18, 0x00, 0xFF, 0x81, 0x31, 0xFE, 0x55, 0x00, 0x6B, 0x02, 0x09,
        0x03, 0x00, 0x01, 0x11, 0x01, 0x43, 0x4E, 0x53, 0x11, 0x31, 0x80, 0x8F,
    ];
    assert_eq!(detect_card_model(&atr_cmcc), CardModel::IncardCmcc);
}

#[test]
fn test_cns_pdata_parser() {
    // Esempio sintetico di tracciato PDATA
    let raw_pdata = b"00006E0400000801012020080101203005ROSSI05MARIO080101198001M0317510RSSMRA80A01H501U03ITA04H501000004F2050AVIA ROMA 100";
    let pdata = PersonalData::parse(raw_pdata).expect("Parsing PDATA fallito");

    assert_eq!(pdata.emettitore, "0000");
    assert_eq!(pdata.data_emissione, "01/01/2020");
    assert_eq!(pdata.data_scadenza, "01/01/2030");
    assert_eq!(pdata.cognome, "ROSSI");
    assert_eq!(pdata.nome, "MARIO");
    assert_eq!(pdata.data_nascita, "01/01/1980");
    assert_eq!(pdata.sesso, "M");
    assert_eq!(pdata.statura, "175");
    assert_eq!(pdata.codice_fiscale, "RSSMRA80A01H501U");
    assert_eq!(pdata.cittadinanza, "ITA");
    assert_eq!(pdata.comune_nascita, "H501");
    assert_eq!(pdata.comune_residenza, "F205");
    assert_eq!(pdata.indirizzo_residenza, "VIA ROMA 1");
}

#[test]
fn test_cns_pdata_extra_parser() {
    let raw_extra = b"00001D06E0000000080000000001N";
    let extra = PersonalDataExtra::parse(raw_extra).expect("Parsing PDATA_EXTRA fallito");

    assert_eq!(extra.ente_rilascio, "E00000");
    assert_eq!(extra.matricola, "00000000");
    assert_eq!(extra.titolarita_pensione, "N");
}

#[test]
fn test_sha256_implementation() {
    let empty_hash = smartcard_driver::crypto::sha256(b"");
    assert_eq!(
        empty_hash.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let abc_hash = smartcard_driver::crypto::sha256(b"abc");
    assert_eq!(
        abc_hash.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn test_sha1_sha384_sha512_and_pss() {
    let sha1_abc = smartcard_driver::crypto::sha1(b"abc");
    assert_eq!(
        sha1_abc.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );

    let sha384_abc = smartcard_driver::crypto::sha384(b"abc");
    assert_eq!(
        sha384_abc.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );

    let sha512_abc = smartcard_driver::crypto::sha512(b"abc");
    assert_eq!(
        sha512_abc.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );

    let pss = smartcard_driver::crypto::emsa_pss_encode(
        &smartcard_driver::crypto::sha256(b"abc"),
        smartcard_driver::crypto::PssHashAlg::Sha256,
        32,
        2047,
    )
    .expect("EMSA-PSS encoding failed");
    assert_eq!(pss.len(), 256);
    assert_eq!(pss[255], 0xBC);
    assert_eq!(pss[0] & 0x80, 0x00);
}

#[test]
fn test_cns_binary_roundtrip() {
    let pd = PersonalData {
        cognome: "ROSSI".into(),
        nome: "MARIO".into(),
        codice_fiscale: "RSSMRA80A01H501U".into(),
        ..Default::default()
    };
    let decoded_pd = PersonalData::from_bytes(&pd.to_bytes()).expect("PersonalData roundtrip failed");
    assert_eq!(decoded_pd, pd);

    let pe = PersonalDataExtra {
        ente_rilascio: "E00000".into(),
        matricola: "12345678".into(),
        ..Default::default()
    };
    let decoded_pe = PersonalDataExtra::from_bytes(&pe.to_bytes()).expect("PersonalDataExtra roundtrip failed");
    assert_eq!(decoded_pe, pe);

    let pv = PersonalDataVar {
        grado: "CAP".into(),
        ente: "Aeronautica Militare".into(),
        ..Default::default()
    };
    let decoded_pv = PersonalDataVar::from_bytes(&pv.to_bytes()).expect("PersonalDataVar roundtrip failed");
    assert_eq!(decoded_pv, pv);
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn build_synthetic_x509(serial: &[u8], modulus: &[u8; 256]) -> Vec<u8> {
    let mut mod_int_val = vec![0x00];
    mod_int_val.extend_from_slice(modulus);
    let rsa_pub = der_tlv(
        0x30,
        &[der_tlv(0x02, &mod_int_val), der_tlv(0x02, &[0x01, 0x00, 0x01])].concat(),
    );
    let mut bit_string_val = vec![0x00];
    bit_string_val.extend_from_slice(&rsa_pub);
    let spki = der_tlv(
        0x30,
        &[der_tlv(0x30, &[0x06, 0x01, 0x00]), der_tlv(0x03, &bit_string_val)].concat(),
    );
    let tbs = der_tlv(
        0x30,
        &[
            der_tlv(0xA0, &der_tlv(0x02, &[0x02])), // v3
            der_tlv(0x02, serial),
            der_tlv(0x30, &[0x06, 0x01, 0x00]), // sigAlg
            der_tlv(0x30, &[0x31, 0x03, 0x02, 0x01, 0x01]), // issuer
            der_tlv(0x30, &[0x05, 0x00]), // validity
            der_tlv(0x30, &[0x31, 0x03, 0x02, 0x01, 0x02]), // subject
            spki,
        ]
        .concat(),
    );
    der_tlv(0x30, &tbs)
}

#[test]
fn test_asn1_and_pkcs11_object_store() {
    let der_firma = build_synthetic_x509(&[0x11, 0x22, 0x33, 0x44], &[0xAB; 256]);
    let der_cns = build_synthetic_x509(&[0x55, 0x66, 0x77, 0x88], &[0xCD; 256]);

    let parsed_firma = ParsedCertificate::parse(&der_firma).expect("ASN.1 parse failed for Firma");
    assert_eq!(parsed_firma.modulus, vec![0xAB; 256]);
    assert_eq!(parsed_firma.exponent, vec![0x01, 0x00, 0x01]);
    assert_eq!(parsed_firma.serial_number, vec![0x02, 0x04, 0x11, 0x22, 0x33, 0x44]);

    let parsed_cns = ParsedCertificate::parse(&der_cns).expect("ASN.1 parse failed for CNS0");

    let mut store = ObjectStore::new();
    store.populate_from_certificates(Some(&parsed_firma), Some(&parsed_cns), Some("ROSSI MARIO".into()));
    store.insert_data_object(9, "EF_DATI_PERSONALI", b"test".to_vec());

    let public_objs = store.find_objects(&[], false);
    assert_eq!(public_objs, vec![1, 2, 3, 4, 7, 9]);

    let all_objs = store.find_objects(&[], true);
    assert_eq!(all_objs, vec![1, 2, 3, 4, 5, 6, 7, 9]);

    let mut cls = CKO_CERTIFICATE;
    let tmpl = [CK_ATTRIBUTE {
        type_: CKA_CLASS,
        pValue: (&mut cls as *mut CK_OBJECT_CLASS) as *mut std::ffi::c_void,
        ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>() as std::ffi::c_ulong,
    }];
    assert_eq!(store.find_objects(&tmpl, false), vec![1, 2]);

    let mut label_buf = [0u8; 32];
    let mut attr_q = [CK_ATTRIBUTE {
        type_: CKA_LABEL,
        pValue: label_buf.as_mut_ptr() as *mut std::ffi::c_void,
        ulValueLen: label_buf.len() as std::ffi::c_ulong,
    }];
    assert_eq!(store.get_attribute_value(1, &mut attr_q), CKR_OK);
    assert_eq!(&label_buf[..attr_q[0].ulValueLen as usize], b"Firma Qualificata");
}

#[test]
fn test_pkcs11_cryptoki_function_list_and_lifecycle() {
    unsafe {
        let mut fn_list_ptr: *const CK_FUNCTION_LIST = std::ptr::null();
        assert_eq!(C_GetFunctionList(&mut fn_list_ptr), CKR_OK);
        assert!(!fn_list_ptr.is_null());

        let fns = &*fn_list_ptr;
        assert_eq!(fns.version.major, 2);
        assert_eq!(fns.version.minor, 40);
        assert_eq!(std::mem::size_of::<CK_FUNCTION_LIST>(), 69 * std::mem::size_of::<usize>());

        let mut slot_id: CK_SLOT_ID = 99;
        assert_eq!(
            C_WaitForSlotEvent(CKF_DONT_BLOCK, &mut slot_id, std::ptr::null_mut()),
            CKR_CRYPTOKI_NOT_INITIALIZED
        );

        assert_eq!(C_Initialize(std::ptr::null_mut()), CKR_OK);

        assert_eq!(
            C_WaitForSlotEvent(CKF_DONT_BLOCK, std::ptr::null_mut(), std::ptr::null_mut()),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            C_WaitForSlotEvent(
                CKF_DONT_BLOCK,
                &mut slot_id,
                (&mut slot_id as *mut CK_SLOT_ID) as *mut std::ffi::c_void,
            ),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            C_WaitForSlotEvent(0xFF, &mut slot_id, std::ptr::null_mut()),
            CKR_ARGUMENTS_BAD
        );
        let wait_rv = C_WaitForSlotEvent(CKF_DONT_BLOCK, &mut slot_id, std::ptr::null_mut());
        assert!(
            wait_rv == CKR_NO_EVENT || wait_rv == CKR_FUNCTION_FAILED || wait_rv == CKR_OK,
            "Valore inatteso da C_WaitForSlotEvent(CKF_DONT_BLOCK): 0x{:08X}",
            wait_rv
        );

        let mut info: CK_INFO = std::mem::zeroed();
        assert_eq!(C_GetInfo(&mut info), CKR_OK);
        assert_eq!(info.cryptoki_version.major, 2);
        assert_eq!(info.cryptoki_version.minor, 40);
        assert!(std::str::from_utf8(&info.library_description).unwrap().starts_with("ATe PKCS#11 Module"));

        let mut mech_count: std::ffi::c_ulong = 0;
        assert_eq!(C_GetMechanismList(0, std::ptr::null_mut(), &mut mech_count), CKR_OK);
        assert_eq!(mech_count, 15);

        let mut mech = CK_MECHANISM {
            mechanism: CKM_SHA256,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        assert_eq!(C_DigestInit(0, &mut mech), CKR_OK);
        let input = b"abc";
        let mut digest = [0u8; 32];
        let mut digest_len: std::ffi::c_ulong = 32;
        assert_eq!(
            C_Digest(
                0,
                input.as_ptr() as *mut u8,
                input.len() as std::ffi::c_ulong,
                digest.as_mut_ptr(),
                &mut digest_len
            ),
            CKR_OK
        );
        assert_eq!(digest_len, 32);
        assert_eq!(digest, smartcard_driver::crypto::sha256(b"abc"));

        let mut rnd = [0u8; 16];
        assert_eq!(C_GenerateRandom(0, rnd.as_mut_ptr(), 16), CKR_OK);
        assert_eq!(C_GenerateRandom(0, std::ptr::null_mut(), 0), CKR_OK);
        assert_eq!(C_GenerateRandom(0, std::ptr::null_mut(), 16), CKR_ARGUMENTS_BAD);

        assert_eq!(C_Finalize(std::ptr::null_mut()), CKR_OK);
        assert_eq!(
            C_WaitForSlotEvent(CKF_DONT_BLOCK, &mut slot_id, std::ptr::null_mut()),
            CKR_CRYPTOKI_NOT_INITIALIZED
        );
    }
}

#[test]
fn test_pcsc_reader_state_abi() {
    use smartcard_driver::pcsc::{ScardReaderState, MAX_ATR_SIZE, SCARD_STATE_UNAWARE};

    let state = ScardReaderState::default();
    assert!(state.sz_reader.is_null());
    assert!(state.pv_user_data.is_null());
    assert_eq!(state.dw_current_state, SCARD_STATE_UNAWARE);
    assert_eq!(state.rgb_atr.len(), MAX_ATR_SIZE);
    assert_eq!(MAX_ATR_SIZE, 33);
    assert_eq!(std::mem::offset_of!(ScardReaderState, rgb_atr), 5 * std::mem::size_of::<usize>());
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<ScardReaderState>(), 80);
}

#[test]
fn test_live_card_probe() {
    let pcsc = match smartcard_driver::pcsc::PcscContext::establish() {
        Ok(c) => c,
        Err(_) => return, // Skip if pcscd not running
    };
    let readers = match pcsc.list_readers() {
        Ok(r) if !r.is_empty() => r,
        _ => return, // Skip if no readers
    };

    println!("\n=== LIVE CARD PROBE ===");
    let conn = match pcsc.connect(&readers[0]) {
        Ok(c) => c,
        Err(_) => return,
    };

    // 1. Read EF.PublicObjectsDescriptor: 14 00 40 00
    println!("--- Testing EF(14 00 40 00) Public Objects Descriptor ---");
    let resp = conn.select_path_from_mf(&[0x14, 0x00, 0x40, 0x00]);
    println!("Select 14 00 40 00: {:?}", resp);
    if let Ok(r) = resp {
        if r.is_success() {
            if let Ok(data) = conn.read_full_ef() {
                println!("Public OD ({} bytes): {:02X?}", data.len(), data);
            }
        }
    }

    // 2. Read EF.PrivateObjectsDescriptor: 14 00 50 00
    println!("--- Testing EF(14 00 50 00) Private Objects Descriptor ---");
    let resp = conn.select_path_from_mf(&[0x14, 0x00, 0x50, 0x00]);
    println!("Select 14 00 50 00: {:?}", resp);
    if let Ok(r) = resp {
        if r.is_success() {
            if let Ok(data) = conn.read_full_ef() {
                println!("Private OD ({} bytes): {:02X?}", data.len(), data);
            }
        }
    }

    // 3. Probe Certificate paths
    println!("--- Probing Certificate EF paths ---");
    let test_paths: Vec<(&str, Vec<u8>)> = vec![
        ("14 00 90 01 11 02", vec![0x14, 0x00, 0x90, 0x01, 0x11, 0x02]),
        ("14 00 90 01 11 03", vec![0x14, 0x00, 0x90, 0x01, 0x11, 0x03]),
        ("14 00 90 01 11 04", vec![0x14, 0x00, 0x90, 0x01, 0x11, 0x04]),
        ("14 00 90 01 20 02", vec![0x14, 0x00, 0x90, 0x01, 0x20, 0x02]),
        ("14 00 90 01 20 03", vec![0x14, 0x00, 0x90, 0x01, 0x20, 0x03]),
        ("14 00 90 01 20 04", vec![0x14, 0x00, 0x90, 0x01, 0x20, 0x04]),
        ("14 00 90 02 11 02", vec![0x14, 0x00, 0x90, 0x02, 0x11, 0x02]),
        ("14 00 90 02 20 02", vec![0x14, 0x00, 0x90, 0x02, 0x20, 0x02]),
        ("11 00 11 02", vec![0x11, 0x00, 0x11, 0x02]),
        ("14 00 90 02", vec![0x14, 0x00, 0x90, 0x02]),
    ];

    for (name, path) in test_paths {
        let resp = conn.select_path_from_mf(&path);
        println!("Select Path {}: {:?}", name, resp.as_ref().map(|r| r.status));
        if let Ok(r) = resp {
            if r.is_success() {
                if let Ok(data) = conn.read_full_ef() {
                    let printable: String = data.iter().filter_map(|&b| if b >= 0x20 && b <= 0x7E { Some(b as char) } else { None }).collect();
                    println!("  -> Read {} bytes. Preview: {}", data.len(), &printable[..std::cmp::min(80, printable.len())]);
                }
            }
        }
    }

    // 4. Test MSE commands non-destructively
    println!("--- Testing MSE Commands in DF 14 00 90 02 ---");
    let _ = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x02]);
    let restore = conn.transmit(&CommandApdu::new(0x00, 0x22, 0xF3, 0x03));
    println!("MSE RESTORE (00 22 F3 03): {:?}", restore.as_ref().map(|r| r.status));

    for k in &[0x02u8, 0x0C, 0x0D, 0x88, 0x84] {
        let set_apdu = CommandApdu::new(0x00, 0x22, 0xF1, 0xB6).with_data(&[0x83, 0x01, *k]);
        let resp = conn.transmit(&set_apdu);
        println!("MSE SET (00 22 F1 B6 03 83 01 {:02X}): {:?}", k, resp.as_ref().map(|r| r.status));
    }

    // 5. Test non-destructive PIN status queries (Lc=0, no attempts consumed)
    println!("--- Testing PIN Status (Lc=0) across environments ---");
    let envs: Vec<(&str, Vec<u8>)> = vec![
        ("MF 3F 00", vec![0x3F, 0x00]),
        ("DF 11 00", vec![0x11, 0x00]),
        ("DF 14 00 90 01", vec![0x14, 0x00, 0x90, 0x01]),
        ("DF 14 00 90 02", vec![0x14, 0x00, 0x90, 0x02]),
    ];

    for (env_name, env_path) in envs {
        let _ = conn.select_path_from_mf(&env_path);
        println!("Environment [{}]:", env_name);
        for p2 in 0x00u8..=0xFF {
            let check_apdu = smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, p2);
            if let Ok(resp) = conn.transmit(&check_apdu) {
                let sw = resp.status.0;
                // Ignora 6A88 (Not found) e 6D00 (Not supported)
                if sw != 0x6A88 && sw != 0x6D00 {
                    println!("  -> P2=0x{:02X}: SW=0x{:04X} ({})", p2, sw, resp.status);
                }
            }
        }
    }
}

#[test]
fn test_signature_pin_unlock_probe() {
    let pcsc = match smartcard_driver::pcsc::PcscContext::establish() {
        Ok(c) => c,
        Err(_) => return,
    };
    let readers = match pcsc.list_readers() {
        Ok(r) if !r.is_empty() => r,
        _ => return,
    };

    println!("\n=======================================================");
    println!("=== SAFE SIGNATURE PIN (0x9D) UNLOCK SEQUENCE PROBE ===");
    println!("=======================================================");

    let conn = match pcsc.connect(&readers[0]) {
        Ok(c) => c,
        Err(e) => {
            println!("Connection failed: {:?}", e);
            return;
        }
    };

    let pin_carta_str = match std::env::var("SMARTCARD_TEST_CARD_PIN") {
        Ok(p) if !p.trim().is_empty() => p,
        _ => {
            println!("Skipping live PIN probe: SMARTCARD_TEST_CARD_PIN not set");
            return;
        }
    };
    let pin_carta = pin_carta_str.as_bytes();

    // --- PROBE 0: Inspect FCP template of DF 14 00 90 02 ---
    println!("\n--- [PROBE 0] SELECT DF 14 00 90 02 requesting FCP ---");
    let sel_fcp = smartcard_driver::apdu::CommandApdu::new(0x00, 0xA4, 0x08, 0x04)
        .with_data(&[0x14, 0x00, 0x90, 0x02])
        .with_le(0);
    if let Ok(resp) = conn.transmit(&sel_fcp) {
        println!("SELECT DF 14 00 90 02 (P2=04, Le=0): SW=0x{:04X}, Data={:02X?}", resp.status.0, resp.data);
    }
    let sel_fci = smartcard_driver::apdu::CommandApdu::new(0x00, 0xA4, 0x08, 0x00)
        .with_data(&[0x14, 0x00, 0x90, 0x02])
        .with_le(0);
    if let Ok(resp) = conn.transmit(&sel_fci) {
        println!("SELECT DF 14 00 90 02 (P2=00, Le=0): SW=0x{:04X}, Data={:02X?}", resp.status.0, resp.data);
    }

    // --- CASE A: Inside DF 14 00 90 02: VERIFY PIN Carta (9000) -> check 0x9D / 0x1D ---
    println!("\n--- [CASE A] Inside DF 14 00 90 02: Verify PIN Carta THEN check 0x9D ---");
    let _ = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x02]);
    println!("Before PIN Carta:");
    let r1 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x9D));
    println!("  -> VERIFY 0x9D (Lc=0): {:?}", r1.as_ref().map(|r| r.status));
    let r2 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x1D));
    println!("  -> VERIFY 0x1D (Lc=0): {:?}", r2.as_ref().map(|r| r.status));

    let v_carta = conn.transmit(&smartcard_driver::apdu::CommandApdu::verify_pin(0x90, pin_carta));
    println!("Verifying PIN Carta (0x90): {:?}", v_carta.as_ref().map(|r| r.status));

    println!("Immediately after PIN Carta verified:");
    let r3 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x9D));
    println!("  -> VERIFY 0x9D (Lc=0): {:?}", r3.as_ref().map(|r| r.status));
    let r4 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x1D));
    println!("  -> VERIFY 0x1D (Lc=0): {:?}", r4.as_ref().map(|r| r.status));

    // --- CASE B: In DF 11 00: Verify PIN Carta -> Select DF 14 00 90 02 -> check 0x9D ---
    println!("\n--- [CASE B] In DF 11 00: Verify PIN Carta -> Select DF 14 00 90 02 -> check 0x9D ---");
    let _ = conn.select_path_from_mf(&[0x11, 0x00]);
    let v_carta_11 = conn.transmit(&smartcard_driver::apdu::CommandApdu::verify_pin(0x90, pin_carta));
    println!("Verifying PIN Carta in DF 11 00: {:?}", v_carta_11.as_ref().map(|r| r.status));
    let _ = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x02]);
    let r5 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x9D));
    println!("  -> VERIFY 0x9D (Lc=0) after DF 11 00 auth: {:?}", r5.as_ref().map(|r| r.status));
    let r6 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x1D));
    println!("  -> VERIFY 0x1D (Lc=0) after DF 11 00 auth: {:?}", r6.as_ref().map(|r| r.status));

    // --- CASE C: In MF 3F 00: Verify PIN Carta -> Select DF 14 00 90 02 -> check 0x9D ---
    println!("\n--- [CASE C] In MF 3F 00: Verify PIN Carta -> Select DF 14 00 90 02 -> check 0x9D ---");
    let _ = conn.select_path_from_mf(&[0x3F, 0x00]);
    let v_carta_mf = conn.transmit(&smartcard_driver::apdu::CommandApdu::verify_pin(0x90, pin_carta));
    println!("Verifying PIN Carta in MF 3F 00: {:?}", v_carta_mf.as_ref().map(|r| r.status));
    let _ = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x02]);
    let r7 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x9D));
    println!("  -> VERIFY 0x9D (Lc=0) after MF auth: {:?}", r7.as_ref().map(|r| r.status));
    let r8 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x1D));
    println!("  -> VERIFY 0x1D (Lc=0) after MF auth: {:?}", r8.as_ref().map(|r| r.status));

    // --- CASE D: In DF 14 00 90 02: MSE RESTORE + MSE SET Key 0x02 -> then check 0x9D ---
    println!("\n--- [CASE D] In DF 14 00 90 02: MSE RESTORE + MSE SET Key 0x02 -> check 0x9D ---");
    let _ = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x02]);
    let mser = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x22, 0xF3, 0x03));
    println!("MSE RESTORE (00 22 F3 03): {:?}", mser.as_ref().map(|r| r.status));
    let mses = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x22, 0xF1, 0xB6).with_data(&[0x83, 0x01, 0x02]));
    println!("MSE SET Key 0x02 (00 22 F1 B6 03 83 01 02): {:?}", mses.as_ref().map(|r| r.status));
    let r9 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x9D));
    println!("  -> VERIFY 0x9D (Lc=0) after MSE SET: {:?}", r9.as_ref().map(|r| r.status));
    let r10 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x1D));
    println!("  -> VERIFY 0x1D (Lc=0) after MSE SET: {:?}", r10.as_ref().map(|r| r.status));

    // --- CASE E: In DF 14 00 90 02: Verify PIN Carta THEN MSE RESTORE + MSE SET Key 0x02 -> check 0x9D ---
    println!("\n--- [CASE E] Verify PIN Carta THEN MSE RESTORE + MSE SET -> check 0x9D ---");
    let _ = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x02]);
    let v_c = conn.transmit(&smartcard_driver::apdu::CommandApdu::verify_pin(0x90, pin_carta));
    println!("Verifying PIN Carta: {:?}", v_c.as_ref().map(|r| r.status));
    let _ = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x22, 0xF3, 0x03));
    let _ = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x22, 0xF1, 0xB6).with_data(&[0x83, 0x01, 0x02]));
    let r11 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x9D));
    println!("  -> VERIFY 0x9D (Lc=0): {:?}", r11.as_ref().map(|r| r.status));
    let r12 = conn.transmit(&smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, 0x1D));
    println!("  -> VERIFY 0x1D (Lc=0): {:?}", r12.as_ref().map(|r| r.status));

    // --- CASE F: Scan all P2 for VERIFY in DF 14 00 90 02 while PIN Carta is verified ---
    println!("\n--- [CASE F] Scan P2 values with PIN Carta active ---");
    for p2 in &[0x10u8, 0x11, 0x1D, 0x1E, 0x1F, 0x81, 0x82, 0x83, 0x90, 0x91, 0x9D, 0x9E, 0x9F] {
        let chk = smartcard_driver::apdu::CommandApdu::new(0x00, 0x20, 0x00, *p2);
        if let Ok(resp) = conn.transmit(&chk) {
            println!("  -> P2=0x{:02X}: SW=0x{:04X} ({})", p2, resp.status.0, resp.status);
        }
    }
}

