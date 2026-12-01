//! Driver per smart card Incard / STMicroelectronics (CMD-2 e CMCC).

use crate::apdu::{CommandApdu, StatusWord};
use crate::card::{CardDriver, CardModel, PinType};
use crate::cns::{PersonalData, PersonalDataExtra, PersonalDataVar};
use crate::pcsc::{CardConnection, PcscError};

pub struct IncardDriver {
    pub is_cmcc: bool,
}

impl IncardDriver {
    pub fn new(is_cmcc: bool) -> Self {
        Self { is_cmcc }
    }

    fn pad_pin(pin: &str) -> Vec<u8> {
        let mut bytes = pin.as_bytes().to_vec();
        while bytes.len() < 8 {
            bytes.push(0xFF);
        }
        bytes
    }

    fn get_pin_reference(&self, pin_type: PinType) -> u8 {
        match pin_type {
            PinType::CardPin => 0x81,
            PinType::CardPuk => 0x81,
            PinType::SignaturePin => 0x82,
            PinType::SignaturePuk => 0x82,
        }
    }
}

impl CardDriver for IncardDriver {
    fn model(&self) -> CardModel {
        if self.is_cmcc {
            CardModel::IncardCmcc
        } else {
            CardModel::IncardCmd2
        }
    }

    fn read_serial(&self, conn: &CardConnection) -> Result<String, PcscError> {
        let serial_path = [0x10, 0x00, 0x10, 0x02];
        let resp = conn.select_path_from_mf(&serial_path)?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Selezione file seriale Incard fallita: {}",
                resp.status
            )));
        }

        let raw = conn.read_full_ef()?;
        let clean_str: String = raw
            .iter()
            .filter(|&&b| b.is_ascii_alphanumeric())
            .map(|&b| b as char)
            .collect();
        Ok(clean_str)
    }

    fn read_personal_data(&self, conn: &CardConnection) -> Result<PersonalData, PcscError> {
        let path = [0x11, 0x00, 0x11, 0x02];
        let resp = conn.select_path_from_mf(&path)?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Selezione EF.DatiPersonali fallita: {}",
                resp.status
            )));
        }

        let raw = conn.read_full_ef()?;
        PersonalData::parse(&raw).map_err(|e| PcscError::ApduError(e.to_string()))
    }

    fn read_personal_data_extra(&self, conn: &CardConnection) -> Result<PersonalDataExtra, PcscError> {
        let path = [0x12, 0x00, 0x12, 0x01];
        let resp = conn.select_path_from_mf(&path)?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Selezione EF.DatiAggiuntivi fallita: {}",
                resp.status
            )));
        }

        let raw = conn.read_full_ef()?;
        PersonalDataExtra::parse(&raw).map_err(|e| PcscError::ApduError(e.to_string()))
    }

    fn read_personal_data_var(&self, conn: &CardConnection) -> Result<PersonalDataVar, PcscError> {
        let path = [0x12, 0x00, 0x12, 0x03];
        let resp = conn.select_path_from_mf(&path)?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Selezione EF.DatiVariabili fallita: {}",
                resp.status
            )));
        }

        let raw = conn.read_full_ef()?;
        PersonalDataVar::parse(&raw).map_err(|e| PcscError::ApduError(e.to_string()))
    }

    fn verify_pin(&self, conn: &CardConnection, pin_type: PinType, pin: &str) -> Result<StatusWord, PcscError> {
        let _ = conn.select_path_from_mf(&[0x11, 0x00])?;
        let pin_ref = self.get_pin_reference(pin_type);
        let pin_bytes = Self::pad_pin(pin);
        let apdu = CommandApdu::verify_pin(pin_ref, &pin_bytes);
        let resp = conn.transmit(&apdu)?;
        Ok(resp.status)
    }

    fn change_pin(&self, conn: &CardConnection, pin_type: PinType, old_pin: &str, new_pin: &str) -> Result<StatusWord, PcscError> {
        let _ = conn.select_path_from_mf(&[0x11, 0x00])?;
        let pin_ref = self.get_pin_reference(pin_type);
        let old_bytes = Self::pad_pin(old_pin);
        let new_bytes = Self::pad_pin(new_pin);
        let apdu = CommandApdu::change_pin(pin_ref, &old_bytes, &new_bytes);
        let resp = conn.transmit(&apdu)?;
        Ok(resp.status)
    }

    fn unblock_pin(&self, conn: &CardConnection, pin_type: PinType, puk: &str, new_pin: &str) -> Result<StatusWord, PcscError> {
        let _ = conn.select_path_from_mf(&[0x11, 0x00])?;
        let pin_ref = self.get_pin_reference(pin_type);
        let puk_bytes = Self::pad_pin(puk);
        let new_bytes = Self::pad_pin(new_pin);
        let apdu = CommandApdu::unblock_pin(pin_ref, &puk_bytes, &new_bytes);
        let resp = conn.transmit(&apdu)?;
        Ok(resp.status)
    }

    fn sign_hash(&self, conn: &CardConnection, key_ref: u8, hash: &[u8]) -> Result<Vec<u8>, PcscError> {
        let mse_data = vec![0x80, 0x01, 0x02, 0x84, 0x01, key_ref];
        let mse_apdu = CommandApdu::new(0x00, 0x22, 0x41, 0xB6).with_data(&mse_data);
        let mse_resp = conn.transmit(&mse_apdu)?;
        if !mse_resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Errore comando MSE SET su Incard: {}",
                mse_resp.status
            )));
        }

        let pso_apdu = CommandApdu::new(0x00, 0x2A, 0x9E, 0x9A)
            .with_data(hash)
            .with_le(256);
        let pso_resp = conn.transmit(&pso_apdu)?;

        if !pso_resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Errore comando PSO CDS su Incard: {}",
                pso_resp.status
            )));
        }

        Ok(pso_resp.data)
    }
}
