//! Modulo Manager: orchestrazione ad alto livello delle operazioni smart card e gestione automatica del ciclo di vita.

use crate::apdu::StatusWord;
use crate::card::ate_obth::AteOberthurDriver;
use crate::card::cardos::CardOsDriver;
use crate::card::incard::IncardDriver;
use crate::card::{detect_card_model, CardDriver, CardModel, PinType};
use crate::cns::{PersonalData, PersonalDataExtra, PersonalDataVar};
use crate::pcsc::{CardConnection, PcscContext, PcscError};
use log::{debug, error, info, trace, warn};

/// Risultato completo dell'ispezione della smart card
#[derive(Debug, Clone)]
pub struct CardInfo {
    pub reader_name: String,
    pub atr_hex: String,
    pub model: CardModel,
    pub serial_number: String,
    pub personal_data: Option<PersonalData>,
    pub extra_data: Option<PersonalDataExtra>,
    pub var_data: Option<PersonalDataVar>,
}

/// Gestore principale per le operazioni su smart card
pub struct SmartCardManager {
    context: PcscContext,
}

impl SmartCardManager {
    pub fn new() -> Result<Self, PcscError> {
        debug!("Inizializzazione SmartCardManager...");
        let context = PcscContext::establish()?;
        Ok(Self { context })
    }

    /// Elenca tutti i lettori disponibili
    pub fn list_readers(&self) -> Result<Vec<String>, PcscError> {
        self.context.list_readers()
    }

    /// Si connette al primo lettore disponibile contenente una smart card valida
    pub fn connect_first_available(&self) -> Result<(CardConnection, Box<dyn CardDriver>), PcscError> {
        let readers = self.list_readers()?;
        for reader in readers {
            debug!("Tentativo di connessione con lettore '{}'...", reader);
            if let Ok(conn) = self.context.connect(&reader) {
                if let Ok(atr) = conn.get_atr() {
                    let model = detect_card_model(&atr);
                    info!("Smart card rilevata in '{}' -> Modello: {}", reader, model.description());
                    let driver: Box<dyn CardDriver> = match model {
                        CardModel::AteOberthurCosmo => Box::new(AteOberthurDriver::new()),
                        CardModel::IncardCmd2 => Box::new(IncardDriver::new(false)),
                        CardModel::IncardCmcc => Box::new(IncardDriver::new(true)),
                        CardModel::CardOsCmd1 => Box::new(CardOsDriver::new()),
                        CardModel::Unknown => {
                            warn!("Modello non riconosciuto con certezza, applico driver generico ATe");
                            Box::new(AteOberthurDriver::new())
                        }
                    };
                    return Ok((conn, driver));
                }
            }
        }
        error!("Nessuna smart card attiva rilevata nei lettori disponibili");
        Err(PcscError::NoReadersFound)
    }

    /// Esegue una lettura completa e formattata di tutti i dati anagrafici e di stato della carta inserita
    pub fn read_full_card_info(&self) -> Result<CardInfo, PcscError> {
        let (conn, driver) = self.connect_first_available()?;
        let atr = conn.get_atr()?;
        let atr_hex = atr.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
        let model = driver.model();
        let serial_number = driver.read_serial(&conn).unwrap_or_else(|_| "NON DISPONIBILE".into());

        debug!("Lettura file EF Dati Personali...");
        let personal_data = driver.read_personal_data(&conn).ok();
        debug!("Lettura file EF Dati Aggiuntivi e Militari...");
        let extra_data = driver.read_personal_data_extra(&conn).ok();
        debug!("Lettura file EF Dati Variabili...");
        let var_data = driver.read_personal_data_var(&conn).ok();

        info!("Lettura completa carta completata. Seriale: {}", serial_number);

        Ok(CardInfo {
            reader_name: conn.reader_name.clone(),
            atr_hex,
            model,
            serial_number,
            personal_data,
            extra_data,
            var_data,
        })
    }

    /// Verifica un PIN sulla smart card
    pub fn verify_pin(&self, pin_type: PinType, pin: &str) -> Result<StatusWord, PcscError> {
        info!("Verifica PIN (Tipo: {:?}, {} caratteri)...", pin_type, pin.len());
        let (conn, driver) = self.connect_first_available()?;
        let res = driver.verify_pin(&conn, pin_type, pin)?;
        if res.is_success() {
            info!("Verifica PIN riuscita (SW: {})", res);
        } else {
            warn!("Verifica PIN fallita (SW: {})", res);
        }
        Ok(res)
    }

    /// Verifica il PIN di firma gestendo l'eventuale prerequisito di sblocco gerarchico con PIN Carta
    pub fn verify_signature_pin(&self, pin_firma: &str, pin_carta: Option<&str>) -> Result<StatusWord, PcscError> {
        info!("Verifica PIN Firma (Firma: {} char, Carta: {})...", 
            pin_firma.len(), 
            pin_carta.map(|c| format!("{} char", c.len())).unwrap_or_else(|| "assente".to_string())
        );
        let (conn, driver) = self.connect_first_available()?;
        let res = driver.verify_signature_pin_hierarchical(&conn, pin_firma, pin_carta)?;
        if res.is_success() {
            info!("Verifica PIN Firma riuscita (SW: {})", res);
        } else {
            warn!("Verifica PIN Firma terminata con SW: {}", res);
        }
        Ok(res)
    }

    /// Modifica un PIN sulla smart card
    pub fn change_pin(&self, pin_type: PinType, old_pin: &str, new_pin: &str) -> Result<StatusWord, PcscError> {
        info!("Richiesta cambio PIN (Tipo: {:?})...", pin_type);
        let (conn, driver) = self.connect_first_available()?;
        let res = driver.change_pin(&conn, pin_type, old_pin, new_pin)?;
        if res.is_success() {
            info!("Cambio PIN completato con successo (SW: {})", res);
        } else {
            warn!("Cambio PIN fallito (SW: {})", res);
        }
        Ok(res)
    }

    /// Sblocca un PIN tramite PUK
    pub fn unblock_pin(&self, pin_type: PinType, puk: &str, new_pin: &str) -> Result<StatusWord, PcscError> {
        info!("Richiesta sblocco PIN tramite PUK (Tipo: {:?})...", pin_type);
        let (conn, driver) = self.connect_first_available()?;
        let res = driver.unblock_pin(&conn, pin_type, puk, new_pin)?;
        if res.is_success() {
            info!("Sblocco PIN completato con successo (SW: {})", res);
        } else {
            warn!("Sblocco PIN fallito (SW: {})", res);
        }
        Ok(res)
    }

    /// Firma un blocco di dati (es. contenuto di un file) con la chiave privata RSA della smart card
    pub fn sign_data(&self, pin_type: PinType, pin: &str, data: &[u8]) -> Result<Vec<u8>, PcscError> {
        self.sign_data_ext(pin_type, pin, None, data)
    }

    /// Firma un blocco di dati gestendo opzionalmente entrambi i PIN per la firma qualificata
    pub fn sign_data_ext(&self, pin_type: PinType, pin: &str, pin_carta_opt: Option<&str>, data: &[u8]) -> Result<Vec<u8>, PcscError> {
        info!("Inizio operazione di firma (Tipo: {:?}, Dati: {} byte)...", pin_type, data.len());
        let (conn, driver) = self.connect_first_available()?;

        // 1. Calcola SHA-256 digest del file/blocco dati
        let hash = crate::crypto::sha256(data);
        let hash_hex = hash.iter().map(|b| format!("{:02X}", b)).collect::<String>();
        debug!("SHA-256 Digest calcolato: {}", hash_hex);

        // 2. Costruisce la struttura standard DigestInfo PKCS#1 v1.5 per SHA-256
        let digest_info = crate::crypto::encode_sha256_digest_info(&hash);
        trace!("DigestInfo PKCS#1 v1.5 ({} byte): {:02X?}", digest_info.len(), digest_info);

        // 3. Esegue la sequenza di firma completa sul driver della carta
        debug!("Invocazione driver.sign_full...");
        match driver.sign_full(&conn, pin_type, pin, pin_carta_opt, &digest_info) {
            Ok(sig) => {
                info!("Firma RSA hardware completata con successo (Dimensione: {} byte / {} bit)", sig.len(), sig.len() * 8);
                Ok(sig)
            }
            Err(e) => {
                error!("Operazione di firma fallita: {}", e);
                Err(e)
            }
        }
    }
}


