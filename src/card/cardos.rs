//! Driver per smart card CardOS (CMD-1).

use crate::apdu::{CommandApdu, StatusWord};
use crate::card::{CardDriver, CardModel, PinType};
use crate::cns::{PersonalData, PersonalDataExtra, PersonalDataVar};
use crate::pcsc::{CardConnection, PcscError};

pub struct CardOsDriver;

impl CardOsDriver {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CardOsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl CardDriver for CardOsDriver {
    fn model(&self) -> CardModel {
        CardModel::CardOsCmd1
    }

    fn read_serial(&self, conn: &CardConnection) -> Result<String, PcscError> {
        let serial_path = [0x10, 0x00, 0x10, 0x03];
        let resp = conn.select_path_from_mf(&serial_path)?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Selezione seriale CardOS fallita: {}",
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
        let path = [0x12, 0x00, 0x30, 0x00, 0x80, 0x00];
        let resp = conn.select_path_from_mf(&path)?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Selezione PDATA CardOS fallita: {}",
                resp.status
            )));
        }

        let raw = conn.read_full_ef()?;
        PersonalData::parse(&raw).map_err(|e| PcscError::ApduError(e.to_string()))
    }

    fn read_personal_data_extra(&self, conn: &CardConnection) -> Result<PersonalDataExtra, PcscError> {
        let path = [0x12, 0x00, 0x30, 0x00, 0x80, 0x01];
        let resp = conn.select_path_from_mf(&path)?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Selezione PDATA_EXTRA CardOS fallita: {}",
                resp.status
            )));
        }

        let raw = conn.read_full_ef()?;
        PersonalDataExtra::parse(&raw).map_err(|e| PcscError::ApduError(e.to_string()))
    }

    fn read_personal_data_var(&self, conn: &CardConnection) -> Result<PersonalDataVar, PcscError> {
        let path = [0x12, 0x00, 0x30, 0x00, 0x80, 0x02];
        let resp = conn.select_path_from_mf(&path)?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Selezione PDATA_VAR CardOS fallita: {}",
                resp.status
            )));
        }

        let raw = conn.read_full_ef()?;
        PersonalDataVar::parse(&raw).map_err(|e| PcscError::ApduError(e.to_string()))
    }

    fn verify_pin(&self, conn: &CardConnection, _pin_type: PinType, pin: &str) -> Result<StatusWord, PcscError> {
        let apdu = CommandApdu::verify_pin(0x01, pin.as_bytes());
        let resp = conn.transmit(&apdu)?;
        Ok(resp.status)
    }

    fn change_pin(&self, conn: &CardConnection, _pin_type: PinType, old_pin: &str, new_pin: &str) -> Result<StatusWord, PcscError> {
        let apdu = CommandApdu::change_pin(0x01, old_pin.as_bytes(), new_pin.as_bytes());
        let resp = conn.transmit(&apdu)?;
        Ok(resp.status)
    }

    fn unblock_pin(&self, conn: &CardConnection, _pin_type: PinType, puk: &str, new_pin: &str) -> Result<StatusWord, PcscError> {
        let apdu = CommandApdu::unblock_pin(0x01, puk.as_bytes(), new_pin.as_bytes());
        let resp = conn.transmit(&apdu)?;
        Ok(resp.status)
    }

    fn sign_hash(&self, _conn: &CardConnection, _key_ref: u8, _hash: &[u8]) -> Result<Vec<u8>, PcscError> {
        Err(PcscError::ApduError("Firma CardOS CMD-1 richiede Secure Messaging 3DES".into()))
    }
}
