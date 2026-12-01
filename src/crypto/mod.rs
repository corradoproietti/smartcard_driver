//! Modulo Crittografico: funzioni di hashing (SHA-256) e formattazione DigestInfo PKCS#1 v1.5.

/// Calcola il digest SHA-256 di un array di byte (standard FIPS PUB 180-4)
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Costruisce la struttura DigestInfo ASN.1 (PKCS#1 v1.5) per SHA-256
pub fn encode_sha256_digest_info(hash: &[u8; 32]) -> Vec<u8> {
    // Header ASN.1 DigestInfo per SHA-256 (OID 2.16.840.1.101.3.4.2.1)
    let header: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x01, 0x05, 0x00, 0x04, 0x20,
    ];
    let mut out = Vec::with_capacity(header.len() + 32);
    out.extend_from_slice(&header);
    out.extend_from_slice(hash);
    out
}

/// Applica il padding PKCS#1 v1.5 di tipo Block Type 1 (BT1) per operazioni con chiave privata RSA (RFC 8017)
pub fn pkcs1_pad_digest_info(digest_info: &[u8], key_len_bytes: usize) -> Vec<u8> {
    if key_len_bytes < digest_info.len() + 3 {
        return digest_info.to_vec();
    }
    let mut em = Vec::with_capacity(key_len_bytes);
    em.push(0x00);
    em.push(0x01);
    let ps_len = key_len_bytes - 3 - digest_info.len();
    em.extend(std::iter::repeat(0xFF).take(ps_len));
    em.push(0x00);
    em.extend_from_slice(digest_info);
    em
}

use des::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use des::{Des, TdesEde2};

/// Cifra un blocco dati con Triple DES (3DES) in modalità CBC con IV specificato
pub fn des3_cbc_encrypt(key: &[u8], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() % 8 != 0 {
        return Err(format!("Dati non allineati a blocchi di 8 byte (len={})", data.len()));
    }
    let cipher = if key.len() == 16 {
        TdesEde2::new_from_slice(key).map_err(|e| format!("Chiave 3DES non valida: {:?}", e))?
    } else if key.len() == 24 {
        if &key[0..8] == &key[16..24] {
            TdesEde2::new_from_slice(&key[0..16]).map_err(|e| format!("Chiave 3DES non valida: {:?}", e))?
        } else {
            return Err("3DES con 3 chiavi indipendenti non supportato al momento".to_string());
        }
    } else {
        return Err(format!("Lunghezza chiave 3DES non valida: {} (attesi 16 o 24 byte)", key.len()));
    };

    let mut current_iv = *iv;
    let mut out = Vec::with_capacity(data.len());

    for chunk in data.chunks_exact(8) {
        let mut block = Array::default();
        for i in 0..8 {
            block[i] = chunk[i] ^ current_iv[i];
        }
        cipher.encrypt_block(&mut block);
        for i in 0..8 {
            current_iv[i] = block[i];
            out.push(block[i]);
        }
    }

    Ok(out)
}

/// Decifra un blocco dati con Triple DES (3DES) in modalità CBC con IV specificato
pub fn des3_cbc_decrypt(key: &[u8], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() % 8 != 0 {
        return Err(format!("Dati non allineati a blocchi di 8 byte (len={})", data.len()));
    }
    let cipher = if key.len() == 16 {
        TdesEde2::new_from_slice(key).map_err(|e| format!("Chiave 3DES non valida: {:?}", e))?
    } else if key.len() == 24 {
        if &key[0..8] == &key[16..24] {
            TdesEde2::new_from_slice(&key[0..16]).map_err(|e| format!("Chiave 3DES non valida: {:?}", e))?
        } else {
            return Err("3DES con 3 chiavi indipendenti non supportato al momento".to_string());
        }
    } else {
        return Err(format!("Lunghezza chiave 3DES non valida: {} (attesi 16 o 24 byte)", key.len()));
    };

    let mut current_iv = *iv;
    let mut out = Vec::with_capacity(data.len());

    for chunk in data.chunks_exact(8) {
        let mut block = Array::default();
        for i in 0..8 {
            block[i] = chunk[i];
        }
        cipher.decrypt_block(&mut block);
        for i in 0..8 {
            out.push(block[i] ^ current_iv[i]);
            current_iv[i] = chunk[i];
        }
    }

    Ok(out)
}

/// Calcola il Retail MAC (ISO/IEC 9797-1 Algorithm 3, ANSI X9.19)
/// - Padding ANSI: zeri fino a multiplo di 8 byte (nessun byte aggiunto se già multiplo)
/// - Cifratura DES-CBC con K1 per tutti i blocchi tranne l'ultimo
/// - Sull'ultimo blocco: DES Encrypt con K1, DES Decrypt con K2, DES Encrypt con K1 (3DES EDE2)
pub fn retail_mac(key: &[u8], data: &[u8]) -> Result<[u8; 8], String> {
    let (k1, k2) = if key.len() >= 16 {
        (&key[0..8], &key[8..16])
    } else {
        return Err(format!("Chiave Retail MAC troppo corta: {} byte (attesi almeno 16)", key.len()));
    };

    let des_k1 = Des::new_from_slice(k1).map_err(|e| format!("K1 non valida: {:?}", e))?;
    let des_k2 = Des::new_from_slice(k2).map_err(|e| format!("K2 non valida: {:?}", e))?;

    // Padding zero (ANSI)
    let pad_len = (8 - (data.len() % 8)) % 8;
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat(0x00).take(pad_len));

    if padded.is_empty() {
        padded.extend_from_slice(&[0u8; 8]);
    }

    let mut iv = [0u8; 8];
    let num_blocks = padded.len() / 8;

    // Blocchi 0..num_blocks-1 con DES-CBC K1
    for block_idx in 0..num_blocks - 1 {
        let chunk = &padded[block_idx * 8..(block_idx + 1) * 8];
        let mut block = Array::default();
        for i in 0..8 {
            block[i] = chunk[i] ^ iv[i];
        }
        des_k1.encrypt_block(&mut block);
        for i in 0..8 {
            iv[i] = block[i];
        }
    }

    // Ultimo blocco con 3DES EDE (K1 encrypt, K2 decrypt, K1 encrypt)
    let last_chunk = &padded[(num_blocks - 1) * 8..num_blocks * 8];
    let mut block = Array::default();
    for i in 0..8 {
        block[i] = last_chunk[i] ^ iv[i];
    }
    des_k1.encrypt_block(&mut block);
    des_k2.decrypt_block(&mut block);
    des_k1.encrypt_block(&mut block);

    let mut mac = [0u8; 8];
    for i in 0..8 {
        mac[i] = block[i];
    }
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_retail_mac_vector() {
        let header = hex_to_bytes("01020304050607080C20009D00000000");
        let data = hex_to_bytes("87110199BC7A89B8DF4BE53A17DACE3B6D81A8");
        let k_mac = hex_to_bytes("FEDCBA98765432101122334455667788");
        let expected = hex_to_bytes("771995F3A27C9D1A");

        let mut msg = header;
        msg.extend_from_slice(&data);

        let mac = retail_mac(&k_mac, &msg).unwrap();
        assert_eq!(&mac[..], &expected[..]);
    }

    #[test]
    fn test_3des_cbc_encrypt_vector() {
        let k_enc = hex_to_bytes("0123456789ABCDEF1122334455667788");
        let mut pt = b"12345678".to_vec();
        pt.push(0x80);
        pt.extend_from_slice(&[0x00; 7]);
        let iv = [0u8; 8];

        let ct = des3_cbc_encrypt(&k_enc, &iv, &pt).unwrap();
        let expected = hex_to_bytes("99BC7A89B8DF4BE53A17DACE3B6D81A8");
        assert_eq!(ct, expected);

        let decrypted = des3_cbc_decrypt(&k_enc, &iv, &ct).unwrap();
        assert_eq!(decrypted, pt);
    }
}


