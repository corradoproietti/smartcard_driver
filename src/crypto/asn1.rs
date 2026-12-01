//! Parser ASN.1 DER minimale per l'estrazione degli attributi PKCS#11 da certificati X.509.

#[derive(Debug, Clone)]
pub struct ParsedCertificate {
    pub raw: Vec<u8>,
    pub serial_number: Vec<u8>, // Codifica DER dell'INTEGER (es. 02 08 ...)
    pub issuer_der: Vec<u8>,    // Codifica DER completa del Name dell'Issuer (30 ...)
    pub subject_der: Vec<u8>,   // Codifica DER completa del Name del Subject (30 ...)
    pub modulus: Vec<u8>,       // Modulo RSA a 256 byte (senza eventuale byte 0x00 di padding del segno)
    pub exponent: Vec<u8>,      // Esponente pubblico (es. [0x01, 0x00, 0x01])
}

/// Rappresenta un elemento TLV (Tag, Length, Value)
pub struct Tlv<'a> {
    pub tag: u8,
    pub raw: &'a [u8],   // Tag + Length + Value
    pub value: &'a [u8], // Solo Value
}

impl<'a> Tlv<'a> {
    pub fn parse(input: &'a [u8]) -> Result<(Self, &'a [u8]), String> {
        if input.is_empty() {
            return Err("Input vuoto".into());
        }
        let tag = input[0];
        if input.len() < 2 {
            return Err("Input troppo corto per la lunghezza TLV".into());
        }

        let first_len = input[1];
        let (val_len, header_len) = if first_len < 0x80 {
            (first_len as usize, 2)
        } else {
            let num_octets = (first_len & 0x7F) as usize;
            if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
                return Err("Lunghezza TLV non valida o non supportata".into());
            }
            let mut len = 0usize;
            for i in 0..num_octets {
                len = (len << 8) | (input[2 + i] as usize);
            }
            (len, 2 + num_octets)
        };

        let total_len = header_len + val_len;
        if input.len() < total_len {
            return Err(format!("Dati insufficienti: attesi {} byte, disponibili {}", total_len, input.len()));
        }

        let raw = &input[..total_len];
        let value = &input[header_len..total_len];
        let remainder = &input[total_len..];

        Ok((Tlv { tag, raw, value }, remainder))
    }
}

impl ParsedCertificate {
    pub fn parse(der: &[u8]) -> Result<Self, String> {
        // 1. Certificate SEQUENCE
        let (cert_seq, _) = Tlv::parse(der)?;
        if cert_seq.tag != 0x30 {
            return Err("Certificato non inizia con SEQUENCE (0x30)".into());
        }

        // 2. tbsCertificate SEQUENCE
        let (tbs_seq, _) = Tlv::parse(cert_seq.value)?;
        if tbs_seq.tag != 0x30 {
            return Err("tbsCertificate non inizia con SEQUENCE (0x30)".into());
        }

        let mut rest = tbs_seq.value;

        // 3. Optional version [0] EXPLICIT
        let (first_field, remainder) = Tlv::parse(rest)?;
        rest = remainder;
        let serial_tlv = if first_field.tag == 0xA0 {
            // Version present, next is serialNumber
            let (sn, remainder2) = Tlv::parse(rest)?;
            rest = remainder2;
            sn
        } else {
            first_field
        };

        if serial_tlv.tag != 0x02 {
            return Err(format!("serialNumber atteso INTEGER (0x02), trovato 0x{:02X}", serial_tlv.tag));
        }
        let serial_number = serial_tlv.raw.to_vec();

        // 4. signature AlgorithmIdentifier
        let (sig_alg, remainder) = Tlv::parse(rest)?;
        if sig_alg.tag != 0x30 {
            return Err("signature AlgorithmIdentifier atteso SEQUENCE".into());
        }
        rest = remainder;

        // 5. issuer Name
        let (issuer_tlv, remainder) = Tlv::parse(rest)?;
        if issuer_tlv.tag != 0x30 {
            return Err("issuer atteso SEQUENCE".into());
        }
        let issuer_der = issuer_tlv.raw.to_vec();
        rest = remainder;

        // 6. validity
        let (validity_tlv, remainder) = Tlv::parse(rest)?;
        if validity_tlv.tag != 0x30 {
            return Err("validity atteso SEQUENCE".into());
        }
        rest = remainder;

        // 7. subject Name
        let (subject_tlv, remainder) = Tlv::parse(rest)?;
        if subject_tlv.tag != 0x30 {
            return Err("subject atteso SEQUENCE".into());
        }
        let subject_der = subject_tlv.raw.to_vec();
        rest = remainder;

        // 8. subjectPublicKeyInfo
        let (spki_tlv, _) = Tlv::parse(rest)?;
        if spki_tlv.tag != 0x30 {
            return Err("subjectPublicKeyInfo atteso SEQUENCE".into());
        }

        // Inside SPKI: AlgorithmIdentifier + BIT STRING
        let (_spki_alg, spki_rest) = Tlv::parse(spki_tlv.value)?;
        let (pub_bitstring, _) = Tlv::parse(spki_rest)?;
        if pub_bitstring.tag != 0x03 {
            return Err("subjectPublicKey atteso BIT STRING (0x03)".into());
        }
        if pub_bitstring.value.is_empty() {
            return Err("BIT STRING chiave pubblica vuota".into());
        }

        // Il primo byte di BIT STRING indica i bit non usati (in genere 0x00)
        let rsa_pub_bytes = &pub_bitstring.value[1..];
        let (rsa_pub_seq, _) = Tlv::parse(rsa_pub_bytes)?;
        if rsa_pub_seq.tag != 0x30 {
            return Err("RSAPublicKey atteso SEQUENCE (0x30)".into());
        }

        // Modulus INTEGER
        let (mod_tlv, exp_rest) = Tlv::parse(rsa_pub_seq.value)?;
        if mod_tlv.tag != 0x02 {
            return Err("Modulus atteso INTEGER (0x02)".into());
        }

        // Exponent INTEGER
        let (exp_tlv, _) = Tlv::parse(exp_rest)?;
        if exp_tlv.tag != 0x02 {
            return Err("Exponent atteso INTEGER (0x02)".into());
        }

        // Se il modulus inizia con 0x00 per via del segno positivo, rimuovilo se > 256
        let mut mod_bytes = mod_tlv.value.to_vec();
        if mod_bytes.len() > 256 && mod_bytes[0] == 0x00 {
            mod_bytes.remove(0);
        }

        Ok(ParsedCertificate {
            raw: der.to_vec(),
            serial_number,
            issuer_der,
            subject_der,
            modulus: mod_bytes,
            exponent: exp_tlv.value.to_vec(),
        })
    }
}
