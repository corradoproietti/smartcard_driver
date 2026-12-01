//! Modulo CNS (Carta Nazionale dei Servizi): decodifica e formattazione dei dati anagrafici e di servizio.

use std::fmt;

/// Struttura per i Dati Personali Pubblici (PDATA - CKO_DATA)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersonalData {
    pub raw_header_len: usize,
    pub emettitore: String,
    pub data_emissione: String,
    pub data_scadenza: String,
    pub cognome: String,
    pub nome: String,
    pub data_nascita: String,
    pub sesso: String,
    pub statura: String,
    pub codice_fiscale: String,
    pub cittadinanza: String,
    pub comune_nascita: String,
    pub stato_estero_nascita: String,
    pub estremi_atto_nascita: String,
    pub comune_residenza: String,
    pub indirizzo_residenza: String,
    pub non_valido_espatrio: String,
}

impl PersonalData {
    /// Decodifica il tracciato ASCII / TLV del file `EF.DatiPersonali` (PDATA)
    pub fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        let fields = parse_cns_fields(raw)?;
        let mut data = PersonalData::default();

        if let Some(f) = fields.get(0) {
            data.emettitore = f.clone();
        }
        if let Some(f) = fields.get(1) {
            data.data_emissione = format_date(f);
        }
        if let Some(f) = fields.get(2) {
            data.data_scadenza = format_date(f);
        }
        if let Some(f) = fields.get(3) {
            data.cognome = f.clone();
        }
        if let Some(f) = fields.get(4) {
            data.nome = f.clone();
        }
        if let Some(f) = fields.get(5) {
            data.data_nascita = format_date(f);
        }
        if let Some(f) = fields.get(6) {
            data.sesso = f.clone();
        }
        if let Some(f) = fields.get(7) {
            data.statura = f.clone();
        }
        if let Some(f) = fields.get(8) {
            data.codice_fiscale = f.clone();
        }
        if let Some(f) = fields.get(9) {
            data.cittadinanza = f.clone();
        }
        if let Some(f) = fields.get(10) {
            data.comune_nascita = f.clone();
        }
        if let Some(f) = fields.get(11) {
            data.stato_estero_nascita = f.clone();
        }
        if let Some(f) = fields.get(12) {
            data.estremi_atto_nascita = f.clone();
        }
        if let Some(f) = fields.get(13) {
            data.comune_residenza = f.clone();
        }
        if let Some(f) = fields.get(14) {
            data.indirizzo_residenza = f.clone();
        }
        if let Some(f) = fields.get(15) {
            data.non_valido_espatrio = f.clone();
        }

        Ok(data)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.emettitore.as_str(),
            self.data_emissione.as_str(),
            self.data_scadenza.as_str(),
            self.cognome.as_str(),
            self.nome.as_str(),
            self.data_nascita.as_str(),
            self.sesso.as_str(),
            self.statura.as_str(),
            self.codice_fiscale.as_str(),
            self.cittadinanza.as_str(),
            self.comune_nascita.as_str(),
            self.stato_estero_nascita.as_str(),
            self.estremi_atto_nascita.as_str(),
            self.comune_residenza.as_str(),
            self.indirizzo_residenza.as_str(),
            self.non_valido_espatrio.as_str(),
        ]
        .join("\x1F")
        .into_bytes()
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        let s = std::str::from_utf8(raw).ok()?;
        let parts: Vec<&str> = s.split('\x1F').collect();
        if parts.len() < 16 {
            return None;
        }
        Some(Self {
            raw_header_len: 0,
            emettitore: parts[0].to_string(),
            data_emissione: parts[1].to_string(),
            data_scadenza: parts[2].to_string(),
            cognome: parts[3].to_string(),
            nome: parts[4].to_string(),
            data_nascita: parts[5].to_string(),
            sesso: parts[6].to_string(),
            statura: parts[7].to_string(),
            codice_fiscale: parts[8].to_string(),
            cittadinanza: parts[9].to_string(),
            comune_nascita: parts[10].to_string(),
            stato_estero_nascita: parts[11].to_string(),
            estremi_atto_nascita: parts[12].to_string(),
            comune_residenza: parts[13].to_string(),
            indirizzo_residenza: parts[14].to_string(),
            non_valido_espatrio: parts[15].to_string(),
        })
    }
}

impl fmt::Display for PersonalData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "=== DATI PERSONALI TITOLARE (PDATA) ===")?;
        writeln!(f, "  Cognome e Nome:    {} {}", self.cognome, self.nome)?;
        writeln!(f, "  Codice Fiscale:    {}", self.codice_fiscale)?;
        writeln!(f, "  Sesso:             {}", self.sesso)?;
        writeln!(f, "  Data di Nascita:   {}", self.data_nascita)?;
        writeln!(f, "  Comune Nascita:    {}", self.comune_nascita)?;
        writeln!(f, "  Cittadinanza:      {}", self.cittadinanza)?;
        writeln!(f, "  Statura (cm):      {}", self.statura)?;
        writeln!(f, "  Comune Residenza:  {}", self.comune_residenza)?;
        writeln!(f, "  Indirizzo:         {}", self.indirizzo_residenza)?;
        writeln!(f, "  Data Emissione:    {}", self.data_emissione)?;
        writeln!(f, "  Data Scadenza:     {}", self.data_scadenza)?;
        writeln!(f, "  Codice Emettitore: {}", self.emettitore)?;
        Ok(())
    }
}

/// Struttura per i Dati Militari e Rilascio (PDATA_EXTRA - CKO_DATA)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersonalDataExtra {
    pub ente_rilascio: String,
    pub categoria_ginevra: String,
    pub matricola: String,
    pub titolarita_pensione: String,
}

impl PersonalDataExtra {
    pub fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        let fields = parse_cns_fields(raw)?;
        let mut data = PersonalDataExtra::default();

        if let Some(f) = fields.get(0) {
            data.ente_rilascio = f.clone();
        }
        if let Some(f) = fields.get(1) {
            data.categoria_ginevra = f.clone();
        }
        if let Some(f) = fields.get(2) {
            data.matricola = f.clone();
        }
        if let Some(f) = fields.get(3) {
            data.titolarita_pensione = f.clone();
        }

        Ok(data)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.ente_rilascio.as_str(),
            self.categoria_ginevra.as_str(),
            self.matricola.as_str(),
            self.titolarita_pensione.as_str(),
        ]
        .join("\x1F")
        .into_bytes()
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        let s = std::str::from_utf8(raw).ok()?;
        let parts: Vec<&str> = s.split('\x1F').collect();
        if parts.len() < 4 {
            return None;
        }
        Some(Self {
            ente_rilascio: parts[0].to_string(),
            categoria_ginevra: parts[1].to_string(),
            matricola: parts[2].to_string(),
            titolarita_pensione: parts[3].to_string(),
        })
    }
}

impl fmt::Display for PersonalDataExtra {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "=== DATI AGGIUNTIVI E MILITARI (PDATA_EXTRA) ===")?;
        writeln!(f, "  Ente Rilascio:       {}", self.ente_rilascio)?;
        writeln!(f, "  Matricola:           {}", self.matricola)?;
        writeln!(f, "  Categoria Ginevra:   {}", self.categoria_ginevra)?;
        writeln!(f, "  Titolarità Pensione: {}", self.titolarita_pensione)?;
        Ok(())
    }
}

/// Struttura per i Dati di Servizio Variabili (PDATA_VAR - CKO_DATA)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersonalDataVar {
    pub segni_particolari: String,
    pub note: String,
    pub grado: String,
    pub anzianita_assoluta: String,
    pub anzianita_grado: String,
    pub ruolo_ufficiali: String,
    pub specializzazione_settore: String,
    pub specializzazione_impiego: String,
    pub incarico_attuale: String,
    pub ente_reparto: String,
    pub categoria: String,
    pub ente: String,
}

impl PersonalDataVar {
    pub fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        let fields = parse_cns_fields(raw)?;
        let mut data = PersonalDataVar::default();

        if let Some(f) = fields.get(0) {
            data.segni_particolari = f.clone();
        }
        if let Some(f) = fields.get(1) {
            data.note = f.clone();
        }
        if let Some(f) = fields.get(2) {
            data.grado = f.clone();
        }
        if let Some(f) = fields.get(3) {
            data.anzianita_assoluta = format_date(f);
        }
        if let Some(f) = fields.get(4) {
            data.anzianita_grado = format_date(f);
        }
        if let Some(f) = fields.get(5) {
            data.ruolo_ufficiali = f.clone();
        }
        if let Some(f) = fields.get(6) {
            data.specializzazione_settore = f.clone();
        }
        if let Some(f) = fields.get(7) {
            data.specializzazione_impiego = f.clone();
        }
        if let Some(f) = fields.get(8) {
            data.incarico_attuale = f.clone();
        }
        if let Some(f) = fields.get(9) {
            data.ente_reparto = f.clone();
        }
        if let Some(f) = fields.get(10) {
            data.categoria = decode_categoria(f);
        }
        if let Some(f) = fields.get(11) {
            data.ente = decode_ente(f);
        }

        Ok(data)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.segni_particolari.as_str(),
            self.note.as_str(),
            self.grado.as_str(),
            self.anzianita_assoluta.as_str(),
            self.anzianita_grado.as_str(),
            self.ruolo_ufficiali.as_str(),
            self.specializzazione_settore.as_str(),
            self.specializzazione_impiego.as_str(),
            self.incarico_attuale.as_str(),
            self.ente_reparto.as_str(),
            self.categoria.as_str(),
            self.ente.as_str(),
        ]
        .join("\x1F")
        .into_bytes()
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        let s = std::str::from_utf8(raw).ok()?;
        let parts: Vec<&str> = s.split('\x1F').collect();
        if parts.len() < 12 {
            return None;
        }
        Some(Self {
            segni_particolari: parts[0].to_string(),
            note: parts[1].to_string(),
            grado: parts[2].to_string(),
            anzianita_assoluta: parts[3].to_string(),
            anzianita_grado: parts[4].to_string(),
            ruolo_ufficiali: parts[5].to_string(),
            specializzazione_settore: parts[6].to_string(),
            specializzazione_impiego: parts[7].to_string(),
            incarico_attuale: parts[8].to_string(),
            ente_reparto: parts[9].to_string(),
            categoria: parts[10].to_string(),
            ente: parts[11].to_string(),
        })
    }
}

impl fmt::Display for PersonalDataVar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "=== DATI DI SERVIZIO VARIABILI (PDATA_VAR) ===")?;
        writeln!(f, "  Grado:               {}", self.grado)?;
        writeln!(f, "  Ente / Forza Armata: {}", self.ente)?;
        writeln!(f, "  Categoria:           {}", self.categoria)?;
        writeln!(f, "  Reparto / Ente:      {}", self.ente_reparto)?;
        writeln!(f, "  Incarico Attuale:    {}", self.incarico_attuale)?;
        writeln!(f, "  Anzianità Assoluta:  {}", self.anzianita_assoluta)?;
        writeln!(f, "  Anzianità di Grado:  {}", self.anzianita_grado)?;
        writeln!(f, "  Specializzazione:    {} / {}", self.specializzazione_settore, self.specializzazione_impiego)?;
        writeln!(f, "  Segni Particolari:   {}", self.segni_particolari)?;
        writeln!(f, "  Note:                {}", self.note)?;
        Ok(())
    }
}

/// Funzione generica di parsing per file CNS formato a coppie (LEN_i, VAL_i) in esadecimale ASCII
fn parse_cns_fields(raw: &[u8]) -> Result<Vec<String>, &'static str> {
    if raw.len() < 6 {
        return Ok(Vec::new());
    }

    // L'header di 6 byte esadecimali ASCII indica la lunghezza totale o 0
    let mut pos = 6;
    let mut fields = Vec::new();

    while pos + 2 <= raw.len() {
        // Se troviamo padding nullo (0x00) o EOF, termina
        if raw[pos] == 0 {
            break;
        }

        // Leggi i 2 byte ASCII esadecimali per la lunghezza del campo
        let len_str = match std::str::from_utf8(&raw[pos..pos + 2]) {
            Ok(s) => s,
            Err(_) => break,
        };

        let field_len = match usize::from_str_radix(len_str, 16) {
            Ok(l) => l,
            Err(_) => break,
        };

        pos += 2;

        if field_len == 0 {
            fields.push(String::new());
            continue;
        }

        if pos + field_len > raw.len() {
            break;
        }

        let val_bytes = &raw[pos..pos + field_len];
        let val_str = String::from_utf8_lossy(val_bytes).trim().to_string();
        fields.push(val_str);

        pos += field_len;
    }

    Ok(fields)
}

fn format_date(s: &str) -> String {
    if s.len() == 8 {
        // Se i caratteri 4..8 sono l'anno (es. "2020", "1980") -> formato GGMMAAAA
        let year_at_end = &s[4..8];
        let year_at_start = &s[0..4];

        if year_at_end.starts_with("19") || year_at_end.starts_with("20") {
            format!("{}/{}/{}", &s[0..2], &s[2..4], year_at_end)
        } else if year_at_start.starts_with("19") || year_at_start.starts_with("20") {
            format!("{}/{}/{}", &s[6..8], &s[4..6], year_at_start)
        } else {
            s.to_string()
        }
    } else {
        s.to_string()
    }
}

fn decode_categoria(code: &str) -> String {
    match code {
        "C" => "C - Civile".into(),
        "S" => "S - Sottufficiale".into(),
        "T" => "T - Truppa".into(),
        "U" => "U - Ufficiale".into(),
        "G" => "G - Graduato".into(),
        "A" => "A - Generale / Ammiraglio".into(),
        _ => code.to_string(),
    }
}

fn decode_ente(code: &str) -> String {
    match code {
        "AM" => "Aeronautica Militare".into(),
        "EI" => "Esercito Italiano".into(),
        "MM" => "Marina Militare".into(),
        "PC" => "Personale Civile".into(),
        "MG" => "Magistratura Militare".into(),
        "ID" => "AgID".into(),
        _ => code.to_string(),
    }
}
