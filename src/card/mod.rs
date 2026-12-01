//! Modulo Card: astrazione dei driver specifici per i chip di smart card.

pub mod ate_obth;
pub mod cardos;
pub mod incard;

use crate::apdu::StatusWord;
use crate::cns::{PersonalData, PersonalDataExtra, PersonalDataVar};
use crate::pcsc::{CardConnection, PcscError};

/// Tipologia di PIN della carta
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinType {
    CardPin,      // PIN Utente / Accesso Carta (0x81)
    CardPuk,      // PUK Utente (0x81 / 0x82)
    SignaturePin, // PIN Firma Digitale (0x82 / 0x84)
    SignaturePuk, // PUK Firma Digitale
}

/// Modello identificato della smart card
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardModel {
    AteOberthurCosmo, // Modello ATe / Oberthur & IDEMIA CNS COSMO ID/ONE v7 & v9
    IncardCmd2,       // CMD-2 / Incard 2048 CNS
    IncardCmcc,       // CMCC Carabinieri
    CardOsCmd1,       // CMD-1 CardOS 4.x
    Unknown,
}

impl CardModel {
    pub fn description(&self) -> &'static str {
        match self {
            CardModel::AteOberthurCosmo => "Modello ATe (Oberthur / IDEMIA CNS COSMO ID/ONE v7/v9)",
            CardModel::IncardCmd2 => "CMD-2 / Modello ATe (ST-Incard T&S 2048 CNS)",
            CardModel::IncardCmcc => "CMCC (Carta Multiservizi Carabinieri)",
            CardModel::CardOsCmd1 => "CMD-1 (CardOS 4.x)",
            CardModel::Unknown => "Smart card non riconosciuta",
        }
    }

    pub fn pkcs11_model(&self) -> &'static str {
        match self {
            CardModel::AteOberthurCosmo => "ATe (OBC)",
            CardModel::IncardCmd2 => "CMD2",
            CardModel::IncardCmcc => "CMCC",
            CardModel::CardOsCmd1 => "CMD",
            CardModel::Unknown => "UNKNOWN",
        }
    }
}

/// Riconosce il modello della smart card in base all'Answer To Reset (ATR)
pub fn detect_card_model(atr: &[u8]) -> CardModel {
    let templates: &[(&[u8], &[u8], CardModel)] = &[
        // IDEMIA CNS COSMO ID/ONE v9 (quella inserita: ... 91 20 01 F1 01 43 4E 53 ...)
        (
            &[
                0x3B, 0xFF, 0x18, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x45, 0x00, 0x6B, 0x05, 0x05,
                0x91, 0x20, 0x01, 0x00, 0x01, 0x43, 0x4E, 0x53, 0x10, 0x31, 0x80, 0x38,
            ],
            &[
                0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                0xFF, 0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            ],
            CardModel::AteOberthurCosmo,
        ),
        // Oberthur CNS COSMO ID/ONE v7
        (
            &[
                0x3B, 0xFF, 0x18, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x45, 0x00, 0x6B, 0x11, 0x05,
                0x07, 0x00, 0x01, 0x11, 0x01, 0x43, 0x4E, 0x53, 0x11, 0x31, 0x80, 0x7B,
            ],
            &[0xFF; 25],
            CardModel::AteOberthurCosmo,
        ),
        // CMD-2 Incard
        (
            &[
                0x3B, 0xFF, 0x18, 0x00, 0xFF, 0x81, 0x31, 0xFE, 0x55, 0x00, 0x6B, 0x02, 0x09,
                0x13, 0x01, 0x01, 0x11, 0x01, 0x43, 0x4E, 0x53, 0x11, 0x31, 0x80, 0x9E,
            ],
            &[0xFF; 25],
            CardModel::IncardCmd2,
        ),
        // CMCC Incard
        (
            &[
                0x3B, 0xFF, 0x18, 0x00, 0xFF, 0x81, 0x31, 0xFE, 0x55, 0x00, 0x6B, 0x02, 0x09,
                0x03, 0x00, 0x01, 0x11, 0x01, 0x43, 0x4E, 0x53, 0x11, 0x31, 0x80, 0x8F,
            ],
            &[0xFF; 25],
            CardModel::IncardCmcc,
        ),
        // CMD-1
        (
            &[
                0x3B, 0x00, 0x98, 0x00, 0xFF, 0xC1, 0x10, 0x31, 0xFE, 0x55, 0x00, 0x00, 0x00,
                0x43, 0x4D, 0x44, 0x00, 0x00, 0x00, 0x00,
            ],
            &[
                0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00,
                0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
            ],
            CardModel::CardOsCmd1,
        ),
    ];

    for (target_atr, mask, model) in templates {
        if atr.len() == target_atr.len() {
            let mut matches = true;
            for i in 0..atr.len() {
                if (atr[i] & mask[i]) != (target_atr[i] & mask[i]) {
                    matches = false;
                    break;
                }
            }
            if matches {
                return *model;
            }
        }
    }

    CardModel::Unknown
}

/// Trait che definisce le operazioni supportate da un driver smart card
pub trait CardDriver: Send + Sync {
    fn model(&self) -> CardModel;
    fn read_serial(&self, conn: &CardConnection) -> Result<String, PcscError>;
    fn read_personal_data(&self, conn: &CardConnection) -> Result<PersonalData, PcscError> {
        let resp = conn.select_path_from_mf(&[0x11, 0x00, 0x11, 0x02])?;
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
        let resp = conn.select_path_from_mf(&[0x12, 0x00, 0x12, 0x01])?;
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
        let resp = conn.select_path_from_mf(&[0x12, 0x00, 0x12, 0x03])?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!(
                "Selezione EF.DatiVariabili fallita: {}",
                resp.status
            )));
        }
        let raw = conn.read_full_ef()?;
        PersonalDataVar::parse(&raw).map_err(|e| PcscError::ApduError(e.to_string()))
    }
    fn verify_pin(&self, conn: &CardConnection, pin_type: PinType, pin: &str) -> Result<StatusWord, PcscError>;
    fn verify_signature_pin_hierarchical(&self, conn: &CardConnection, pin_firma: &str, _pin_carta: Option<&str>) -> Result<StatusWord, PcscError> {
        self.verify_pin(conn, PinType::SignaturePin, pin_firma)
    }
    fn change_pin(&self, conn: &CardConnection, pin_type: PinType, old_pin: &str, new_pin: &str) -> Result<StatusWord, PcscError>;
    fn unblock_pin(&self, conn: &CardConnection, pin_type: PinType, puk: &str, new_pin: &str) -> Result<StatusWord, PcscError>;
    fn read_certificate(&self, conn: &CardConnection, _pin_type: PinType) -> Result<Vec<u8>, PcscError> {
        let path = [0x11, 0x00, 0x11, 0x03];
        let resp = conn.select_path_from_mf(&path)?;
        if !resp.is_success() {
            return Err(PcscError::ApduError(format!("Selezione EF.Certificato CNS fallita: {}", resp.status)));
        }
        conn.read_full_ef()
    }
    fn sign_hash(&self, conn: &CardConnection, key_ref: u8, hash: &[u8]) -> Result<Vec<u8>, PcscError>;
    fn sign_full(
        &self,
        conn: &CardConnection,
        pin_type: PinType,
        pin: &str,
        pin_carta: Option<&str>,
        digest_info: &[u8],
    ) -> Result<Vec<u8>, PcscError> {
        // Implementazione di default per smart card generiche: verifica PIN prima, poi firma
        let sw = match pin_type {
            PinType::SignaturePin => self.verify_signature_pin_hierarchical(conn, pin, pin_carta)?,
            _ => self.verify_pin(conn, pin_type, pin)?,
        };
        if !sw.is_success() {
            return Err(PcscError::ApduError(format!(
                "Verifica PIN fallita prima della firma: {}",
                sw
            )));
        }
        let key_ref = match pin_type {
            PinType::SignaturePin => 0x88,
            _ => 0x84,
        };
        self.sign_hash(conn, key_ref, digest_info)
    }
}

