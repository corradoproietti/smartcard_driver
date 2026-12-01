use smartcard_driver::apdu::{CommandApdu, StatusWord};
use smartcard_driver::card::{detect_card_model, CardModel};
use smartcard_driver::cns::{PersonalData, PersonalDataExtra};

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
        ("DF 14 00 90 02", vec![0x14, 0x00, 0x90, 0x02]),
    ];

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

