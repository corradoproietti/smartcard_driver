use crate::apdu::{CommandApdu, StatusWord};
use crate::card::{CardDriver, CardModel, PinType};
use crate::pcsc::{CardConnection, PcscError};
use log::{debug, info, warn};

const ATE_SM_ENC_KEY: [u8; 16] = [
    0x0E, 0xDA, 0x16, 0x57, 0x5E, 0x57, 0x49, 0x10,
    0x8A, 0x9B, 0x3D, 0x61, 0xC2, 0xC2, 0x04, 0x57,
];

const ATE_SM_MAC_KEY: [u8; 16] = [
    0x5B, 0x91, 0x51, 0x9B, 0x37, 0x97, 0x89, 0x7C,
    0x34, 0x6D, 0xDC, 0xA7, 0xBF, 0xC2, 0xEC, 0xE6,
];

pub struct AteOberthurDriver;

impl AteOberthurDriver {
    pub fn new() -> Self {
        Self
    }

    /// Codifica un comando APDU secondo il Secure Messaging (SM) di Oberthur / IDEMIA COSMO v9
    fn encode_sm_apdu(
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        plaintext_data: &[u8],
        challenge: &[u8; 8],
        le: Option<u8>,
    ) -> Result<CommandApdu, PcscError> {
        let mut padded = plaintext_data.to_vec();
        padded.push(0x80);
        while padded.len() % 8 != 0 {
            padded.push(0x00);
        }

        let iv = [0u8; 8];
        let ciphertext = crate::crypto::des3_cbc_encrypt(&ATE_SM_ENC_KEY, &iv, &padded)
            .map_err(|e| PcscError::ApduError(format!("Errore cifratura 3DES SM: {}", e)))?;

        // Tag 87 TLV
        let mut tag_87 = Vec::new();
        tag_87.push(0x87);
        let val_len = 1 + ciphertext.len();
        if val_len < 0x80 {
            tag_87.push(val_len as u8);
        } else if val_len <= 0xFF {
            tag_87.push(0x81);
            tag_87.push(val_len as u8);
        } else {
            tag_87.push(0x82);
            tag_87.push((val_len >> 8) as u8);
            tag_87.push((val_len & 0xFF) as u8);
        }
        tag_87.push(0x01); // Indicatore di padding
        tag_87.extend_from_slice(&ciphertext);

        // Header Block: Challenge (8 byte) || (CLA | 0x0C) || INS || P1 || P2 || 00 00 00 00 (16 byte)
        let sm_cla = cla | 0x0C;
        let mut header_block = [0u8; 16];
        header_block[0..8].copy_from_slice(challenge);
        header_block[8] = sm_cla;
        header_block[9] = ins;
        header_block[10] = p1;
        header_block[11] = p2;

        let mut mac_input = Vec::with_capacity(16 + tag_87.len());
        mac_input.extend_from_slice(&header_block);
        mac_input.extend_from_slice(&tag_87);

        let mac = crate::crypto::retail_mac(&ATE_SM_MAC_KEY, &mac_input)
            .map_err(|e| PcscError::ApduError(format!("Errore calcolo Retail MAC SM: {}", e)))?;

        let mut tag_8e = Vec::with_capacity(10);
        tag_8e.push(0x8E);
        tag_8e.push(0x08);
        tag_8e.extend_from_slice(&mac);

        let mut apdu_data = Vec::with_capacity(tag_87.len() + tag_8e.len());
        apdu_data.extend_from_slice(&tag_87);
        apdu_data.extend_from_slice(&tag_8e);

        let mut apdu = CommandApdu::new(sm_cla, ins, p1, p2).with_data(&apdu_data);
        if let Some(le_val) = le {
            apdu = apdu.with_le(le_val as u16);
        }
        Ok(apdu)
    }

    /// Estrae il ciphertext dal TLV Tag 87 nella risposta SM
    fn extract_tag_87_ciphertext(data: &[u8]) -> Result<Vec<u8>, PcscError> {
        if data.is_empty() || data[0] != 0x87 {
            return Err(PcscError::ApduError(format!("Risposta SM non valida: atteso Tag 0x87, ricevuto {:?}", data.get(0))));
        }
        let mut idx = 1;
        if idx >= data.len() {
            return Err(PcscError::ApduError("Risposta Tag 87 troncata".to_string()));
        }
        let first_len = data[idx];
        idx += 1;
        let val_len = if first_len == 0xFF || first_len == 0x82 {
            if idx + 1 >= data.len() {
                return Err(PcscError::ApduError("Lunghezza Tag 87 troncata".to_string()));
            }
            let len = ((data[idx] as usize) << 8) | (data[idx + 1] as usize);
            idx += 2;
            len
        } else if first_len == 0x81 {
            if idx >= data.len() {
                return Err(PcscError::ApduError("Lunghezza Tag 87 troncata".to_string()));
            }
            let len = data[idx] as usize;
            idx += 1;
            len
        } else {
            first_len as usize
        };

        if idx >= data.len() {
            return Err(PcscError::ApduError("Indicatore di padding Tag 87 assente".to_string()));
        }
        // Il primo byte del valore è il padding indicator (0x01)
        idx += 1;
        let ct_len = if val_len > 0 { val_len - 1 } else { 0 };
        if idx + ct_len > data.len() {
            return Err(PcscError::ApduError(format!("Ciphertext Tag 87 incompleto: attesi {} byte, disponibili {}", ct_len, data.len() - idx)));
        }

        Ok(data[idx..idx + ct_len].to_vec())
    }

    /// In Oberthur/IDEMIA Cosmo (Modello ATe), il PIN viene inviato senza padding aggiuntivo
    fn format_pin(pin: &str) -> Vec<u8> {
        pin.as_bytes().to_vec()
    }

    /// Rileva gli ID delle chiavi private leggendo EF.PrivateObjectsDescriptor (14 00 50 00)
    /// Ritorna (key_firma, key_auth)
    fn detect_key_ids(&self, conn: &CardConnection) -> (u8, u8) {
        if let Ok(resp) = conn.select_path_from_mf(&[0x14, 0x00, 0x50, 0x00]) {
            if resp.is_success() {
                if let Ok(data) = conn.read_full_ef() {
                    let mut keys = Vec::new();
                    let mut i = 5;
                    while i + 4 < data.len() {
                        if data[i] == 0xFF && data[i + 1] == 0x30 {
                            keys.push(data[i + 2]);
                        }
                        i += 5;
                    }
                    if !keys.is_empty() {
                        let sign_key = keys[0];
                        let auth_key = if keys.len() > 1 { keys[1] } else { 0x0C };
                        debug!("AteOberthurDriver: Chiavi private rilevate da OD_PRV: Firma=0x{:02X}, Auth=0x{:02X}", sign_key, auth_key);
                        return (sign_key, auth_key);
                    }
                }
            }
        }
        (0x02, 0x0C)
    }

    fn get_pin_reference(&self, pin_type: PinType) -> u8 {
        match pin_type {
            PinType::CardPin => 0x10,      // PIN Carta / CNS (0x10 / 0x90)
            PinType::CardPuk => 0x11,      // PUK Carta (0x11 / 0x91)
            PinType::SignaturePin => 0x9D, // PIN Firma Digitale PIN_FF (0x9D)
            PinType::SignaturePuk => 0x9E, // PUK Firma Digitale PUK_FF (0x9E)
        }
    }

    fn select_pin_environment(&self, conn: &CardConnection, pin_type: PinType) -> Result<(), PcscError> {
        match pin_type {
            PinType::SignaturePin | PinType::SignaturePuk => {
                debug!("Selezione ambiente PIN Firma: DF(14 00 90 02)...");
                let _ = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x02])?;
            }
            PinType::CardPin | PinType::CardPuk => {
                debug!("Selezione ambiente PIN Carta: MF(3F 00)...");
                let _ = conn.select_path_from_mf(&[])?;
            }
        }
        Ok(())
    }

    /// Esegue il comando PSO: CDS (INS=0x2A, P1=0x9E, P2=0x9A) con Secure Messaging e restituisce la firma decifrata a 256 byte
    fn execute_pso_cds(&self, conn: &CardConnection, data_to_sign: &[u8]) -> Result<Vec<u8>, PcscError> {
        // 1. GET CHALLENGE
        debug!("AteOberthurDriver: GET CHALLENGE per PSO: CDS...");
        let chal_apdu = CommandApdu::new(0x00, 0x84, 0x00, 0x00).with_le(0x08);
        let resp_chal = conn.transmit(&chal_apdu)?;
        if !resp_chal.is_success() || resp_chal.data.len() != 8 {
            return Err(PcscError::ApduError(format!("GET CHALLENGE per PSO CDS fallito: {}", resp_chal.status)));
        }
        let challenge: [u8; 8] = resp_chal.data.as_slice().try_into().unwrap();

        // 2. GIVE RANDOM
        let host_random: [u8; 8] = [0x67, 0xC6, 0x69, 0x73, 0x51, 0xFF, 0x4A, 0xEC];
        debug!("AteOberthurDriver: GIVE RANDOM (80 86 00 00 08)...");
        let random_apdu = CommandApdu::new(0x80, 0x86, 0x00, 0x00).with_data(&host_random);
        let resp_rand = conn.transmit(&random_apdu)?;
        if !resp_rand.is_success() {
            return Err(PcscError::ApduError(format!("GIVE RANDOM fallito: {}", resp_rand.status)));
        }

        // 3. PSO: CDS con Secure Messaging (0C 2A 9E 9A)
        debug!("AteOberthurDriver: Esecuzione PSO Compute Digital Signature (0C 2A 9E 9A) sotto Secure Messaging (data len={})...", data_to_sign.len());
        let sm_pso_apdu = Self::encode_sm_apdu(
            0x00, 0x2A, 0x9E, 0x9A,
            data_to_sign,
            &challenge,
            Some(0x00),
        )?;
        let resp_pso = conn.transmit(&sm_pso_apdu)?;

        if !resp_pso.is_success() && resp_pso.status.0 != 0x6310 && !resp_pso.status.has_more_bytes() {
            return Err(PcscError::ApduError(format!("Comando PSO CDS fallito con SW: {}", resp_pso.status)));
        }

        // 4. Lettura blocco chained della risposta se necessario
        let mut full_resp_data = resp_pso.data.clone();
        if resp_pso.status.0 == 0x6310 || resp_pso.status.has_more_bytes() || full_resp_data.len() < 269 {
            debug!("AteOberthurDriver: Lettura blocco residuo di risposta firma...");
            let check_apdu = CommandApdu::new(0x0C, 0x2A, 0x9E, 0x9A).with_le(0x00);
            let resp_check = conn.transmit(&check_apdu)?;
            let le_next: u16 = if resp_check.status.is_wrong_length() {
                resp_check.status.sw2() as u16
            } else if resp_check.status.has_more_bytes() {
                resp_check.status.sw2() as u16
            } else {
                0x17
            };

            let read_apdu = CommandApdu::new(0x0C, 0x2A, 0x9E, 0x9A).with_le(le_next);
            let resp_next = conn.transmit(&read_apdu)?;
            if !resp_next.data.is_empty() {
                full_resp_data.extend_from_slice(&resp_next.data);
            }
        }

        // 5. Decifratura 3DES-CBC del Tag 87
        let ciphertext = Self::extract_tag_87_ciphertext(&full_resp_data)?;
        debug!("AteOberthurDriver: Decifratura firma 3DES-CBC (dimensione ciphertext {} byte)...", ciphertext.len());
        let iv = [0u8; 8];
        let decrypted = crate::crypto::des3_cbc_decrypt(&ATE_SM_ENC_KEY, &iv, &ciphertext)
            .map_err(|e| PcscError::ApduError(format!("Errore decifratura firma 3DES: {}", e)))?;

        if decrypted.len() < 256 {
            return Err(PcscError::ApduError(format!("Firma decifrata troppo corta: {} byte (attesi 256)", decrypted.len())));
        }
        let signature = decrypted[0..256].to_vec();
        info!("AteOberthurDriver: Firma RSA-2048 decifrata con successo! (256 byte / 2048 bit)");
        Ok(signature)
    }
}

impl Default for AteOberthurDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl CardDriver for AteOberthurDriver {
    fn model(&self) -> CardModel {
        CardModel::AteOberthurCosmo
    }

    /// Legge il numero seriale (ID Carta) dal path `10 00 10 02`
    fn read_serial(&self, conn: &CardConnection) -> Result<String, PcscError> {
        debug!("Lettura seriale carta da EF(10 00 10 02)...");
        let serial_path = [0x10, 0x00, 0x10, 0x02];
        let resp = conn.select_path_from_mf(&serial_path)?;
        if !resp.is_success() {
            warn!("Selezione EF(10 00 10 02) fallita: {}", resp.status);
            return Err(PcscError::ApduError(format!(
                "Selezione file seriale fallita: {}",
                resp.status
            )));
        }

        let raw = conn.read_full_ef()?;
        if raw.len() >= 17 {
            // Il seriale sui file Oberthur/ATe si trova all'offset 8 ed è lungo 9 caratteri (es. AA0000000)
            let candidate = &raw[8..17];
            let serial_str = String::from_utf8_lossy(candidate).trim().to_string();
            if !serial_str.is_empty() {
                return Ok(serial_str);
            }
        }

        let clean_str: String = raw
            .iter()
            .filter(|&&b| b.is_ascii_alphanumeric())
            .map(|&b| b as char)
            .collect();
        Ok(clean_str)
    }

    /// Verifica il PIN della carta o di firma
    fn verify_pin(&self, conn: &CardConnection, pin_type: PinType, pin: &str) -> Result<StatusWord, PcscError> {
        self.select_pin_environment(conn, pin_type)?;

        let pin_ref = self.get_pin_reference(pin_type);
        let pin_bytes = Self::format_pin(pin);
        let apdu = CommandApdu::verify_pin(pin_ref, &pin_bytes);
        let resp = conn.transmit(&apdu)?;
        Ok(resp.status)
    }

    /// Verifica il PIN di firma eseguendo l'autenticazione gerarchica sotto Secure Messaging (SM)
    fn verify_signature_pin_hierarchical(&self, conn: &CardConnection, pin_firma: &str, pin_carta: Option<&str>) -> Result<StatusWord, PcscError> {
        // 1. Reset al Master File (MF)
        let _ = conn.select_path_from_mf(&[])?;

        // 2. Se è fornito esplicitamente un PIN Carta, esegue l'autenticazione preventiva
        if let Some(c_pin) = pin_carta {
            let trimmed = c_pin.trim();
            if !trimmed.is_empty() {
                debug!("AteOberthurDriver: [Passo 1/2] Autenticazione PIN Carta (00 20 00 90)...");
                let card_bytes = Self::format_pin(trimmed);
                let apdu_carta = CommandApdu::verify_pin(0x90, &card_bytes);
                let mut resp_carta = conn.transmit(&apdu_carta)?;
                if resp_carta.status.0 == 0x6A88 || resp_carta.status.0 == 0x6D00 {
                    let apdu_local = CommandApdu::verify_pin(0x10, &card_bytes);
                    resp_carta = conn.transmit(&apdu_local)?;
                }
                if !resp_carta.is_success() {
                    return Ok(resp_carta.status);
                }
                debug!("AteOberthurDriver: PIN Carta verificato con successo.");
            }
        }

        // 3. Selezione DF Ambiente Chiavi Firma [14 00 90 02]
        let resp_df = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x02])?;
        if !resp_df.is_success() {
            return Ok(resp_df.status);
        }

        // 4. MSE RESTORE 03 + MSE SET (Key 0x02, P2=0xB6)
        let restore_apdu = CommandApdu::new(0x00, 0x22, 0xF3, 0x03);
        let _ = conn.transmit(&restore_apdu)?;
        let mse_apdu = CommandApdu::new(0x00, 0x22, 0xF1, 0xB6).with_data(&[0x83, 0x01, 0x02]);
        let resp_mse = conn.transmit(&mse_apdu)?;
        if !resp_mse.is_success() {
            return Ok(resp_mse.status);
        }

        // 5. GET CHALLENGE per Secure Messaging
        let chal_apdu = CommandApdu::new(0x00, 0x84, 0x00, 0x00).with_le(0x08);
        let resp_chal = conn.transmit(&chal_apdu)?;
        if !resp_chal.is_success() || resp_chal.data.len() != 8 {
            return Ok(resp_chal.status);
        }
        let challenge: [u8; 8] = resp_chal.data.as_slice().try_into().unwrap();

        // 6. VERIFY PIN Firma sotto Secure Messaging (0C 20 00 9D)
        debug!("AteOberthurDriver: Invio VERIFY PIN Firma (0C 20 00 9D) sotto Secure Messaging...");
        let pin_bytes = Self::format_pin(pin_firma.trim());
        let sm_verify = Self::encode_sm_apdu(0x00, 0x20, 0x00, 0x9D, &pin_bytes, &challenge, Some(0xFF))?;
        let resp_verify = conn.transmit(&sm_verify)?;
        Ok(resp_verify.status)
    }

    /// Modifica il PIN della carta o di firma
    fn change_pin(&self, conn: &CardConnection, pin_type: PinType, old_pin: &str, new_pin: &str) -> Result<StatusWord, PcscError> {
        self.select_pin_environment(conn, pin_type)?;

        let pin_ref = self.get_pin_reference(pin_type);
        let old_bytes = Self::format_pin(old_pin);
        let new_bytes = Self::format_pin(new_pin);
        let apdu = CommandApdu::change_pin(pin_ref, &old_bytes, &new_bytes);
        let resp = conn.transmit(&apdu)?;
        Ok(resp.status)
    }

    /// Sblocca il PIN utilizzando il PUK
    fn unblock_pin(&self, conn: &CardConnection, pin_type: PinType, puk: &str, new_pin: &str) -> Result<StatusWord, PcscError> {
        self.select_pin_environment(conn, pin_type)?;

        let pin_ref = self.get_pin_reference(pin_type);
        let puk_bytes = Self::format_pin(puk);
        let new_bytes = Self::format_pin(new_pin);
        let apdu = CommandApdu::unblock_pin(pin_ref, &puk_bytes, &new_bytes);
        let resp = conn.transmit(&apdu)?;
        Ok(resp.status)
    }

    /// Legge il certificato X.509 DER dal DF 14 00 90 01
    fn read_certificate(&self, conn: &CardConnection, pin_type: PinType) -> Result<Vec<u8>, PcscError> {
        let ef_bytes: [u8; 2] = match pin_type {
            PinType::SignaturePin => [0x20, 0x02],
            _ => [0x20, 0x03],
        };

        let full_path = [0x14, 0x00, 0x90, 0x01, ef_bytes[0], ef_bytes[1]];
        let mut resp_ef = conn.select_path_from_mf(&full_path)?;
        if !resp_ef.is_success() {
            // Fallback a selezione a due passi: DF 14 00 90 01 -> EF 20 02 / 20 03
            let resp_df = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x01])?;
            if !resp_df.is_success() {
                return Err(PcscError::ApduError(format!("Selezione DF certificati fallita: {}", resp_df.status)));
            }
            let sel_ef = CommandApdu::new(0x00, 0xA4, 0x00, 0x00)
                .with_data(&ef_bytes)
                .with_le(256);
            resp_ef = conn.transmit(&sel_ef)?;
            if !resp_ef.is_success() {
                return Err(PcscError::ApduError(format!("Selezione EF certificato {:02X?} fallita: {}", ef_bytes, resp_ef.status)));
            }
        }

        // Determina la dimensione del file dai dati FCP (Tag 80)
        let mut expected_len = 2048;
        if let Some(pos) = resp_ef.data.windows(2).position(|w| w[0] == 0x80 && w[1] == 0x02) {
            if pos + 3 < resp_ef.data.len() {
                expected_len = ((resp_ef.data[pos + 2] as usize) << 8) | (resp_ef.data[pos + 3] as usize);
            }
        }

        let mut offset: u16 = 0;
        let mut cert_data = Vec::with_capacity(expected_len);
        while (offset as usize) < expected_len {
            let rem = expected_len - (offset as usize);
            let chunk = if rem > 0xFF { 0xFF } else { rem as u8 };
            let apdu = CommandApdu::read_binary(offset, chunk);
            let resp = conn.transmit(&apdu)?;
            if !resp.is_success() && !resp.status.has_more_bytes() {
                if resp.status.is_wrong_length() {
                    let exact_le = resp.status.sw2();
                    let retry_apdu = CommandApdu::read_binary(offset, exact_le);
                    let retry_resp = conn.transmit(&retry_apdu)?;
                    if retry_resp.is_success() && !retry_resp.data.is_empty() {
                        cert_data.extend_from_slice(&retry_resp.data);
                    }
                }
                break;
            }
            if resp.data.is_empty() {
                break;
            }
            cert_data.extend_from_slice(&resp.data);
            offset += resp.data.len() as u16;
            if resp.data.len() < chunk as usize {
                break;
            }
        }

        Ok(cert_data)
    }

    /// Esegue la firma crittografica RSA completa
    fn sign_full(
        &self,
        conn: &CardConnection,
        pin_type: PinType,
        pin_firma: &str,
        pin_carta: Option<&str>,
        digest_info: &[u8],
    ) -> Result<Vec<u8>, PcscError> {
        if pin_type == PinType::SignaturePin {
            // === FLUSSO FIRMA QUALIFICATA (ATe / CNS ATe-OBTH) SOTTO SECURE MESSAGING ===
            let mf_apdu = CommandApdu::new(0x00, 0xA4, 0x00, 0x00).with_data(&[0x3F, 0x00]);

            // 1. Reset MF
            let _ = conn.transmit(&mf_apdu)?;

            // 2. Passo 1/2: Verifica PIN Carta (CNS) se fornito
            if let Some(c_pin) = pin_carta {
                let trimmed = c_pin.trim();
                if !trimmed.is_empty() {
                    debug!("AteOberthurDriver: [Passo 1/2] Autenticazione PIN Carta (00 20 00 90)...");
                    let card_bytes = Self::format_pin(trimmed);
                    let apdu_carta = CommandApdu::verify_pin(0x90, &card_bytes);
                    let resp_carta = conn.transmit(&apdu_carta)?;
                    if !resp_carta.is_success() {
                        warn!("Verifica PIN Carta fallita: {}", resp_carta.status);
                        return Err(PcscError::ApduError(format!(
                            "Verifica PIN Carta fallita ({}): impossibile procedere con la firma",
                            resp_carta.status
                        )));
                    }
                    debug!("AteOberthurDriver: PIN Carta verificato con successo (90 00).");
                }
            }

            // 3. Selezione DF Ambiente Chiavi Firma [14 00 90 02]
            let _ = conn.transmit(&mf_apdu)?;
            debug!("AteOberthurDriver: Selezione DF Ambiente Chiavi Firma [14 00 90 02]...");
            let sel_df = CommandApdu::new(0x00, 0xA4, 0x08, 0x00)
                .with_data(&[0x14, 0x00, 0x90, 0x02])
                .with_le(0xFF);
            let resp_df = conn.transmit(&sel_df)?;
            if !resp_df.is_success() {
                return Err(PcscError::ApduError(format!("Selezione DF 14 00 90 02 fallita: {}", resp_df.status)));
            }

            // 4. MSE RESTORE 03
            debug!("AteOberthurDriver: Esecuzione MSE RESTORE (00 22 F3 03)...");
            let restore_apdu = CommandApdu::new(0x00, 0x22, 0xF3, 0x03);
            let _ = conn.transmit(&restore_apdu)?;

            // 5. MSE SET (Key 0x02, DST Template B6)
            debug!("AteOberthurDriver: Configurazione Security Environment (MSE SET, Key 0x02, P2=0xB6)...");
            let mse_apdu = CommandApdu::new(0x00, 0x22, 0xF1, 0xB6).with_data(&[0x83, 0x01, 0x02]);
            let resp_mse = conn.transmit(&mse_apdu)?;
            if !resp_mse.is_success() {
                return Err(PcscError::ApduError(format!("MSE SET fallito: {}", resp_mse.status)));
            }

            // 6. GET CHALLENGE per Secure Messaging
            debug!("AteOberthurDriver: GET CHALLENGE per Secure Messaging (00 84 00 00 08)...");
            let chal_apdu = CommandApdu::new(0x00, 0x84, 0x00, 0x00).with_le(0x08);
            let resp_chal = conn.transmit(&chal_apdu)?;
            if !resp_chal.is_success() || resp_chal.data.len() != 8 {
                return Err(PcscError::ApduError(format!("GET CHALLENGE fallito: {}", resp_chal.status)));
            }
            let challenge: [u8; 8] = resp_chal.data.as_slice().try_into().unwrap();

            // 7. Passo 2/2: VERIFY PIN Firma sotto Secure Messaging (0C 20 00 9D)
            debug!("AteOberthurDriver: [Passo 2/2] Verifica PIN Firma Digitale (0C 20 00 9D) sotto Secure Messaging...");
            let pin_bytes = Self::format_pin(pin_firma.trim());
            let sm_verify = Self::encode_sm_apdu(0x00, 0x20, 0x00, 0x9D, &pin_bytes, &challenge, Some(0xFF))?;
            let resp_verify = conn.transmit(&sm_verify)?;
            if !resp_verify.is_success() {
                warn!("Verifica PIN Firma SM fallita: {}", resp_verify.status);
                return Err(PcscError::ApduError(format!(
                    "Verifica PIN Firma fallita prima della firma: {}",
                    resp_verify.status
                )));
            }
            debug!("AteOberthurDriver: PIN Firma verificato con successo sotto Secure Messaging (90 00)!");

            // 8. Esecuzione PSO: CDS sotto Secure Messaging
            // Tenta prima con digest_info completo (o raw hash se digest_info fallisce con 6A 80)
            match self.execute_pso_cds(conn, digest_info) {
                Ok(sig) => Ok(sig),
                Err(e) => {
                    if digest_info.len() >= 32 {
                        let raw_hash = &digest_info[digest_info.len() - 32..];
                        debug!("AteOberthurDriver: Tentativo di fallback con raw hash (32 byte)...");
                        self.execute_pso_cds(conn, raw_hash)
                    } else {
                        Err(e)
                    }
                }
            }
        } else {
            // === FLUSSO FIRMA AUTENTICAZIONE (CNS0 - Key 0x0C) ===
            // La chiave CNS0 (0x0C) utilizza il template CT (MSE SET P2=0xB8) e PSO: DEC Chained (10/00 2A 80 86)
            // su blocco PKCS#1 v1.5 Block Type 1 (00 01 FF...FF 00 || DigestInfo) preceduto da indicatore 0x00 (257 byte).
            let (_sign_key_detected, auth_key_detected) = self.detect_key_ids(conn);
            let key_ref = auth_key_detected;

            // 1. Selezione DF Ambiente Chiavi [14 00 90 02]
            debug!("AteOberthurDriver: Selezione DF Ambiente Chiavi [14 00 90 02] (Key 0x{:02X})...", key_ref);
            let resp_df = conn.select_path_from_mf(&[0x14, 0x00, 0x90, 0x02])?;
            if !resp_df.is_success() {
                return Err(PcscError::ApduError(format!("Selezione DF 14 00 90 02 fallita: {}", resp_df.status)));
            }

            // 2. MSE RESTORE 03 (00 22 F3 03)
            let restore_apdu = CommandApdu::new(0x00, 0x22, 0xF3, 0x03);
            let _ = conn.transmit(&restore_apdu)?;

            // 3. MSE SET per chiave CNS0 (00 22 F1 B8 03 83 01 <key_ref>)
            let mse_apdu = CommandApdu::new(0x00, 0x22, 0xF1, 0xB8).with_data(&[0x83, 0x01, key_ref]);
            let resp_mse = conn.transmit(&mse_apdu)?;
            if !resp_mse.is_success() {
                return Err(PcscError::ApduError(format!("MSE SET (B8) per CNS0 fallito: {}", resp_mse.status)));
            }

            // 4. Verifica PIN Carta (P2=0x10, fallback P2=0x90 solo se 0x6A88/0x6D00)
            debug!("AteOberthurDriver: Verifica PIN Carta (P2=0x10)...");
            let pin_bytes = Self::format_pin(pin_firma.trim());
            let apdu_pin10 = CommandApdu::verify_pin(0x10, &pin_bytes);
            let mut resp_auth = conn.transmit(&apdu_pin10)?;
            if resp_auth.status.0 == 0x6A88 || resp_auth.status.0 == 0x6D00 {
                let apdu_pin90 = CommandApdu::verify_pin(0x90, &pin_bytes);
                resp_auth = conn.transmit(&apdu_pin90)?;
            }
            if !resp_auth.is_success() {
                return Err(PcscError::ApduError(format!("Verifica PIN Carta fallita: {}", resp_auth.status)));
            }

            // 5. Costruzione blocco PKCS#1 v1.5 BT1 a 256 byte + byte indicatore 0x00 iniziale (257 byte totali)
            let bt1_block = if digest_info.len() == 256 {
                digest_info.to_vec()
            } else if digest_info.len() + 11 <= 256 {
                crate::crypto::pkcs1_pad_digest_info(digest_info, 256)
            } else {
                return Err(PcscError::ApduError(format!(
                    "Dati da firmare troppo lunghi per RSA-2048 BT1: {} byte",
                    digest_info.len()
                )));
            };

            let mut dec_buf = Vec::with_capacity(257);
            dec_buf.push(0x00);
            dec_buf.extend_from_slice(&bt1_block);

            // 6. Esecuzione PSO: DEC Chained (10 2A 80 86 81 <129 byte> + 00 2A 80 86 80 <128 byte> 00)
            debug!("AteOberthurDriver: Esecuzione PSO DEC Chained [1/2] (10 2A 80 86, 129 byte)...");
            let pso_chunk1 = CommandApdu::new(0x10, 0x2A, 0x80, 0x86).with_data(&dec_buf[0..129]);
            let resp1 = conn.transmit(&pso_chunk1)?;
            if !resp1.is_success() {
                return Err(PcscError::ApduError(format!("PSO DEC Chained [1/2] fallito: {}", resp1.status)));
            }

            debug!("AteOberthurDriver: Esecuzione PSO DEC Chained [2/2] (00 2A 80 86, 128 byte)...");
            let pso_chunk2 = CommandApdu::new(0x00, 0x2A, 0x80, 0x86)
                .with_data(&dec_buf[129..257])
                .with_le(256);
            let resp2 = conn.transmit(&pso_chunk2)?;
            if !resp2.is_success() && resp2.status.0 != 0x6310 && !resp2.status.has_more_bytes() {
                return Err(PcscError::ApduError(format!("PSO DEC Chained [2/2] fallito: {}", resp2.status)));
            }

            let mut sig = resp2.data;
            if resp2.status.has_more_bytes() {
                let get_resp = CommandApdu::new(0x00, 0xC0, 0x00, 0x00).with_le(resp2.status.sw2() as u16);
                let more = conn.transmit(&get_resp)?;
                if !more.data.is_empty() {
                    sig.extend_from_slice(&more.data);
                }
            } else if resp2.status.0 == 0x6310 || sig.len() < 256 {
                let check_apdu = CommandApdu::new(0x00, 0x2A, 0x80, 0x86).with_le(256);
                let resp_check = conn.transmit(&check_apdu)?;
                if !resp_check.data.is_empty() {
                    sig.extend_from_slice(&resp_check.data);
                } else if resp_check.status.is_wrong_length() {
                    let read_apdu = CommandApdu::new(0x00, 0x2A, 0x80, 0x86).with_le(resp_check.status.sw2() as u16);
                    let resp_next = conn.transmit(&read_apdu)?;
                    if !resp_next.data.is_empty() {
                        sig.extend_from_slice(&resp_next.data);
                    }
                }
            }

            Ok(sig)
        }
    }

    /// Esegue la firma crittografica RSA su un digest tramite comandi MSE + PSO: CDS
    fn sign_hash(&self, conn: &CardConnection, key_ref: u8, hash: &[u8]) -> Result<Vec<u8>, PcscError> {
        // Manage Security Environment (MSE: SET - CToken::MSESet)
        let p2 = 0xB6; // CToken::MSESet usa sempre 0xB6 per PSO CDS
        let mse_apdu = CommandApdu::new(0x00, 0x22, 0xF1, p2).with_data(&[0x83, 0x01, key_ref]);
        let mse_resp = conn.transmit(&mse_apdu)?;
        if !mse_resp.is_success() {
            let fallback_data = vec![0x80, 0x01, 0x02, 0x84, 0x01, key_ref];
            let fallback_apdu = CommandApdu::new(0x00, 0x22, 0x41, p2).with_data(&fallback_data);
            let fallback_resp = conn.transmit(&fallback_apdu)?;
            if !fallback_resp.is_success() {
                return Err(PcscError::ApduError(format!(
                    "Errore comando MSE SET: {}",
                    mse_resp.status
                )));
            }
        }

        // Perform Security Operation: Compute Digital Signature (PSO: CDS)
        let pso_apdu = CommandApdu::new(0x00, 0x2A, 0x9E, 0x9A)
            .with_data(hash)
            .with_le(256);
        let mut pso_resp = conn.transmit(&pso_apdu)?;

        if !pso_resp.is_success() {
            let padded = crate::crypto::pkcs1_pad_digest_info(hash, 256);
            let pso_bt1 = CommandApdu::new(0x00, 0x2A, 0x9E, 0x9A)
                .with_data(&padded)
                .with_le(256);
            if let Ok(resp) = conn.transmit(&pso_bt1) {
                if resp.is_success() {
                    pso_resp = resp;
                }
            }
        }

        if !pso_resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Errore comando PSO CDS: {}",
                pso_resp.status
            )));
        }

        Ok(pso_resp.data)
    }
}
