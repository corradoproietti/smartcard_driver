//! Modulo APDU ISO 7816-4: strutture per comandi e risposte APDU, gestione codici di stato (Status Word).

use std::fmt;

/// Codici di classe APDU comuni
pub mod cla {
    pub const ISO: u8 = 0x00;
    pub const CHAINING: u8 = 0x10;
    pub const PROPRIETARY: u8 = 0x80;
}

/// Codici di istruzione APDU (INS) ISO 7816-4
pub mod ins {
    pub const SELECT: u8 = 0xA4;
    pub const READ_BINARY: u8 = 0xB0;
    pub const UPDATE_BINARY: u8 = 0xD6;
    pub const READ_RECORD: u8 = 0xB2;
    pub const VERIFY: u8 = 0x20;
    pub const CHANGE_REFERENCE_DATA: u8 = 0x24;
    pub const RESET_RETRY_COUNTER: u8 = 0x2C;
    pub const GET_CHALLENGE: u8 = 0x84;
    pub const EXTERNAL_AUTHENTICATE: u8 = 0x82;
    pub const MSE: u8 = 0x22; // Manage Security Environment
    pub const PSO: u8 = 0x2A; // Perform Security Operation
    pub const GET_RESPONSE: u8 = 0xC0;
    pub const GET_DATA: u8 = 0xCA;
}

/// Rappresentazione di un comando APDU (ISO 7816-4)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandApdu {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
    pub le: Option<u16>,
}

impl CommandApdu {
    pub fn new(cla: u8, ins: u8, p1: u8, p2: u8) -> Self {
        Self {
            cla,
            ins,
            p1,
            p2,
            data: Vec::new(),
            le: None,
        }
    }

    pub fn with_data(mut self, data: &[u8]) -> Self {
        self.data = data.to_vec();
        self
    }

    pub fn with_le(mut self, le: u16) -> Self {
        self.le = Some(le);
        self
    }

    /// Serializza l'APDU in formato byte ISO 7816-4 (Short o Extended APDU)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + 1 + self.data.len() + 1);
        buf.push(self.cla);
        buf.push(self.ins);
        buf.push(self.p1);
        buf.push(self.p2);

        if !self.data.is_empty() {
            if self.data.len() <= 255 {
                buf.push(self.data.len() as u8);
                buf.extend_from_slice(&self.data);
            } else {
                // Extended APDU
                buf.push(0x00);
                buf.push(((self.data.len() >> 8) & 0xFF) as u8);
                buf.push((self.data.len() & 0xFF) as u8);
                buf.extend_from_slice(&self.data);
            }
        }

        if let Some(le) = self.le {
            if self.data.len() > 255 {
                // Se Lc è esteso, anche Le deve essere codificato su 2 byte (ISO 7816-4)
                buf.push(((le >> 8) & 0xFF) as u8);
                buf.push((le & 0xFF) as u8);
            } else if le <= 256 {
                buf.push(if le == 256 { 0x00 } else { le as u8 });
            } else {
                if self.data.is_empty() {
                    buf.push(0x00);
                }
                buf.push(((le >> 8) & 0xFF) as u8);
                buf.push((le & 0xFF) as u8);
            }
        }

        buf
    }

    // --- Metodi di convenienza per comandi ISO 7816 comuni ---

    /// Crea un comando SELECT per File ID / Path (P1=0x08 seleziona da MF)
    pub fn select_path_from_mf(path: &[u8]) -> Self {
        Self::new(cla::ISO, ins::SELECT, 0x08, 0x00).with_data(path)
    }

    /// Crea un comando SELECT per File ID relativo (P1=0x00)
    pub fn select_relative_file(file_id: u16) -> Self {
        let data = [(file_id >> 8) as u8, (file_id & 0xFF) as u8];
        Self::new(cla::ISO, ins::SELECT, 0x00, 0x00).with_data(&data)
    }

    /// Crea un comando SELECT per AID applicazione (P1=0x04)
    pub fn select_aid(aid: &[u8]) -> Self {
        Self::new(cla::ISO, ins::SELECT, 0x04, 0x00).with_data(aid)
    }

    /// Crea un comando READ BINARY (fino a 255 byte)
    pub fn read_binary(offset: u16, length: u8) -> Self {
        Self::new(
            cla::ISO,
            ins::READ_BINARY,
            ((offset >> 8) & 0xFF) as u8,
            (offset & 0xFF) as u8,
        )
        .with_le(if length == 0 { 256 } else { length as u16 })
    }

    /// Crea un comando VERIFY PIN
    pub fn verify_pin(pin_reference: u8, pin: &[u8]) -> Self {
        Self::new(cla::ISO, ins::VERIFY, 0x00, pin_reference).with_data(pin)
    }

    /// Crea un comando CHANGE PIN
    pub fn change_pin(pin_reference: u8, old_pin: &[u8], new_pin: &[u8]) -> Self {
        let mut data = Vec::with_capacity(old_pin.len() + new_pin.len());
        data.extend_from_slice(old_pin);
        data.extend_from_slice(new_pin);
        Self::new(cla::ISO, ins::CHANGE_REFERENCE_DATA, 0x00, pin_reference).with_data(&data)
    }

    /// Crea un comando UNBLOCK PIN con PUK
    pub fn unblock_pin(pin_reference: u8, puk: &[u8], new_pin: &[u8]) -> Self {
        let mut data = Vec::with_capacity(puk.len() + new_pin.len());
        data.extend_from_slice(puk);
        data.extend_from_slice(new_pin);
        Self::new(cla::ISO, ins::RESET_RETRY_COUNTER, 0x00, pin_reference).with_data(&data)
    }
}

/// Codice di stato restituito dalla smart card (SW1 || SW2)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusWord(pub u16);

impl StatusWord {
    pub const SUCCESS: StatusWord = StatusWord(0x9000);

    pub fn sw1(&self) -> u8 {
        ((self.0 >> 8) & 0xFF) as u8
    }

    pub fn sw2(&self) -> u8 {
        (self.0 & 0xFF) as u8
    }

    pub fn is_success(&self) -> bool {
        self.0 == 0x9000
    }

    pub fn has_more_bytes(&self) -> bool {
        self.sw1() == 0x61
    }

    pub fn is_wrong_length(&self) -> bool {
        self.sw1() == 0x6C
    }

    /// Ritorna il numero di tentativi PIN rimasti se SW = 0x63CX
    pub fn pin_retries_remaining(&self) -> Option<u8> {
        if self.sw1() == 0x63 && (self.sw2() & 0xF0) == 0xC0 {
            Some(self.sw2() & 0x0F)
        } else {
            None
        }
    }

    pub fn is_pin_blocked(&self) -> bool {
        self.0 == 0x6983
    }

    pub fn is_security_status_not_satisfied(&self) -> bool {
        self.0 == 0x6982
    }

    pub fn is_file_not_found(&self) -> bool {
        self.0 == 0x6A82
    }

    /// Descrizione leggibile in lingua italiana dello stato
    pub fn description(&self) -> &'static str {
        match self.0 {
            0x9000 => "Operazione completata con successo (OK)",
            0x6281 => "Dati di ritorno incompleti o corrotti",
            0x6300 => "Verifica fallita",
            0x63C0 => "PIN bloccato (0 tentativi rimasti)",
            0x63C1 => "Tentativi rimasti: 1",
            0x63C2 => "Tentativi rimasti: 2",
            0x63C3 => "Tentativi rimasti: 3",
            0x6400 => "Stato della memoria non modificato",
            0x6581 => "Errore memoria EEPROM / chip",
            0x6700 => "Lunghezza dati errata (Wrong length)",
            0x6882 => "Secure messaging non supportato",
            0x6981 => "Comando incompatibile con la struttura file",
            0x6982 => "Stato di sicurezza non soddisfatto (PIN richiesto)",
            0x6983 => "PIN o PUK bloccato definitivamente (Authentication blocked)",
            0x6984 => "Dati di riferimento invalidati",
            0x6985 => "Condizioni di utilizzo non soddisfatte",
            0x6A80 => "Parametri nel campo dati non corretti",
            0x6A81 => "Funzione o algoritmo non supportato",
            0x6A82 => "File o applicazione non trovata (File not found)",
            0x6A83 => "Record non trovato",
            0x6A86 => "Parametri P1/P2 errati",
            0x6A88 => "Dati referenziati non trovati",
            0x6D00 => "Istruzione (INS) non supportata dalla carta",
            0x6E00 => "Classe (CLA) non supportata dalla carta",
            _ => {
                if self.sw1() == 0x61 {
                    "Byte disponibili per la lettura (GET RESPONSE)"
                } else if self.sw1() == 0x6C {
                    "Lunghezza Le errata (re-inviare con lunghezza esatta indicata da SW2)"
                } else if (self.0 & 0xFFF0) == 0x63C0 {
                    "PIN non corretto con tentativi residui"
                } else {
                    "Codice di stato smart card non documentato"
                }
            }
        }
    }
}

impl fmt::Display for StatusWord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:04X} ({})", self.0, self.description())
    }
}

/// Risposta APDU ricevuta dalla smart card
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseApdu {
    pub data: Vec<u8>,
    pub status: StatusWord,
}

impl ResponseApdu {
    pub fn from_raw(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() < 2 {
            return Err("Risposta APDU troppo corta (meno di 2 byte per SW1/SW2)");
        }
        let data_len = raw.len() - 2;
        let data = raw[..data_len].to_vec();
        let sw = ((raw[data_len] as u16) << 8) | (raw[data_len + 1] as u16);
        Ok(Self {
            data,
            status: StatusWord(sw),
        })
    }

    pub fn is_success(&self) -> bool {
        self.status.is_success()
    }
}
