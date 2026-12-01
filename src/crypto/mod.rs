//! Modulo Crittografico: funzioni di hashing (SHA-1, SHA-256, SHA-384, SHA-512), DigestInfo PKCS#1 v1.5, EMSA-PSS e 3DES/Retail MAC.

pub mod asn1;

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

/// Costruisce la struttura DigestInfo ASN.1 (PKCS#1 v1.5) per SHA-1
pub fn encode_sha1_digest_info(hash: &[u8; 20]) -> Vec<u8> {
    let header: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14,
    ];
    let mut out = Vec::with_capacity(header.len() + 20);
    out.extend_from_slice(&header);
    out.extend_from_slice(hash);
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

/// Costruisce la struttura DigestInfo ASN.1 (PKCS#1 v1.5) per SHA-384
pub fn encode_sha384_digest_info(hash: &[u8; 48]) -> Vec<u8> {
    let header: [u8; 19] = [
        0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x02, 0x05, 0x00, 0x04, 0x30,
    ];
    let mut out = Vec::with_capacity(header.len() + 48);
    out.extend_from_slice(&header);
    out.extend_from_slice(hash);
    out
}

/// Costruisce la struttura DigestInfo ASN.1 (PKCS#1 v1.5) per SHA-512
pub fn encode_sha512_digest_info(hash: &[u8; 64]) -> Vec<u8> {
    let header: [u8; 19] = [
        0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x03, 0x05, 0x00, 0x04, 0x40,
    ];
    let mut out = Vec::with_capacity(header.len() + 64);
    out.extend_from_slice(&header);
    out.extend_from_slice(hash);
    out
}

/// Calcola il digest SHA-1 di un array di byte (FIPS PUB 180-4)
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn sha512_core(mut h: [u64; 8], data: &[u8]) -> [u64; 8] {
    let bit_len = (data.len() as u128) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 128) != 112 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&chunk[8 * i..8 * i + 8]);
            w[i] = u64::from_be_bytes(b);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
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

        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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
    h
}

/// Calcola il digest SHA-384 di un array di byte (FIPS PUB 180-4)
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let h = sha512_core(
        [
            0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
            0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
        ],
        data,
    );
    let mut out = [0u8; 48];
    for i in 0..6 {
        out[8 * i..8 * i + 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Calcola il digest SHA-512 di un array di byte (FIPS PUB 180-4)
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let h = sha512_core(
        [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ],
        data,
    );
    let mut out = [0u8; 64];
    for i in 0..8 {
        out[8 * i..8 * i + 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PssHashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl PssHashAlg {
    pub fn hash_len(&self) -> usize {
        match self {
            PssHashAlg::Sha1 => 20,
            PssHashAlg::Sha256 => 32,
            PssHashAlg::Sha384 => 48,
            PssHashAlg::Sha512 => 64,
        }
    }

    pub fn hash(&self, data: &[u8]) -> Vec<u8> {
        match self {
            PssHashAlg::Sha1 => sha1(data).to_vec(),
            PssHashAlg::Sha256 => sha256(data).to_vec(),
            PssHashAlg::Sha384 => sha384(data).to_vec(),
            PssHashAlg::Sha512 => sha512(data).to_vec(),
        }
    }
}

/// MGF1 (Mask Generation Function 1) secondo RFC 8017 Appendice B.2.1
pub fn mgf1(seed: &[u8], mask_len: usize, hash_alg: PssHashAlg) -> Vec<u8> {
    let mut t = Vec::with_capacity(mask_len + hash_alg.hash_len());
    let mut counter: u32 = 0;
    while t.len() < mask_len {
        let mut msg = Vec::with_capacity(seed.len() + 4);
        msg.extend_from_slice(seed);
        msg.extend_from_slice(&counter.to_be_bytes());
        t.extend_from_slice(&hash_alg.hash(&msg));
        counter += 1;
    }
    t.truncate(mask_len);
    t
}

/// Codifica EMSA-PSS (RFC 8017 Section 9.1.1) per firme RSA-PSS (richieste da TLS 1.2 / TLS 1.3)
pub fn emsa_pss_encode(
    m_hash: &[u8],
    hash_alg: PssHashAlg,
    s_len: usize,
    em_bits: usize,
) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let h_len = hash_alg.hash_len();
    if m_hash.len() != h_len {
        return Err(format!(
            "Lunghezza m_hash ({}) non corrispondente a {:?} ({})",
            m_hash.len(),
            hash_alg,
            h_len
        ));
    }
    let em_len = em_bits.div_ceil(8);
    if em_len < h_len + s_len + 2 {
        return Err("Errore codifica EMSA-PSS: em_len troppo piccolo".into());
    }

    let mut salt = vec![0u8; s_len];
    if s_len > 0 {
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("Impossibile leggere /dev/urandom per salt PSS: {}", e))?;
        f.read_exact(&mut salt)
            .map_err(|e| format!("Errore lettura salt PSS: {}", e))?;
    }

    // M' = (0x)00 00 00 00 00 00 00 00 || m_hash || salt
    let mut m_prime = Vec::with_capacity(8 + h_len + s_len);
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(m_hash);
    m_prime.extend_from_slice(&salt);

    let h = hash_alg.hash(&m_prime);

    // DB = PS || 0x01 || salt
    let ps_len = em_len - s_len - h_len - 2;
    let mut db = Vec::with_capacity(em_len - h_len - 1);
    db.extend(std::iter::repeat(0x00).take(ps_len));
    db.push(0x01);
    db.extend_from_slice(&salt);

    let db_mask = mgf1(&h, em_len - h_len - 1, hash_alg);
    let mut masked_db: Vec<u8> = db.iter().zip(db_mask.iter()).map(|(a, b)| a ^ b).collect();

    // Azzera gli (8 * em_len - em_bits) bit più significativi del primo byte
    let zero_bits = 8 * em_len - em_bits;
    if zero_bits > 0 && zero_bits < 8 {
        masked_db[0] &= 0xFF >> zero_bits;
    }

    // EM = maskedDB || H || 0xbc
    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&masked_db);
    em.extend_from_slice(&h);
    em.push(0xBC);
    Ok(em)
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

fn init_tdes_cipher(key: &[u8]) -> Result<TdesEde2, String> {
    if key.len() == 16 {
        TdesEde2::new_from_slice(key).map_err(|e| format!("Chiave 3DES non valida: {:?}", e))
    } else if key.len() == 24 {
        if &key[0..8] == &key[16..24] {
            TdesEde2::new_from_slice(&key[0..16]).map_err(|e| format!("Chiave 3DES non valida: {:?}", e))
        } else {
            Err("3DES con 3 chiavi indipendenti non supportato al momento".to_string())
        }
    } else {
        Err(format!("Lunghezza chiave 3DES non valida: {} (attesi 16 o 24 byte)", key.len()))
    }
}

/// Cifra un blocco dati con Triple DES (3DES) in modalità CBC con IV specificato
pub fn des3_cbc_encrypt(key: &[u8], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() % 8 != 0 {
        return Err(format!("Dati non allineati a blocchi di 8 byte (len={})", data.len()));
    }
    let cipher = init_tdes_cipher(key)?;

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
    let cipher = init_tdes_cipher(key)?;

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
