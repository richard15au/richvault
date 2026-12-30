//! RFC 6238 / RFC 4226 TOTP (6-digit, 30-second step, HMAC-SHA1) authenticator,
//! plus `otpauth://` and Google Authenticator `otpauth-migration://` URI parsing.

use crate::error::CryptoError;

const TOTP_STEP_SECS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOtpAccount {
    pub issuer: String,
    pub account_name: String,
    pub secret_base32: String,
}

/// Parses either a standard `otpauth://totp/...` URI or a Google Authenticator
/// `otpauth-migration://offline?data=...` export URI into one or more TOTP accounts.
pub fn parse_otpauth_uri(uri: &str) -> Result<Vec<ParsedOtpAccount>, CryptoError> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("otpauth-migration://") {
        parse_google_migration_uri(trimmed)
    } else if lower.starts_with("otpauth://") {
        Ok(vec![parse_single_otpauth_uri(trimmed)?])
    } else {
        // Treat as raw Base32 secret.
        let _ = decode_base32(trimmed)?;
        Ok(vec![ParsedOtpAccount {
            issuer: "Authenticator".into(),
            account_name: String::new(),
            secret_base32: trimmed.to_ascii_uppercase(),
        }])
    }
}

fn parse_single_otpauth_uri(uri: &str) -> Result<ParsedOtpAccount, CryptoError> {
    let without_scheme = uri
        .get("otpauth://".len()..)
        .ok_or_else(|| CryptoError::InvalidFormat("invalid otpauth URI".into()))?;
    let (_, rest) = without_scheme
        .split_once('/')
        .ok_or_else(|| CryptoError::InvalidFormat("missing otpauth label".into()))?;
    let (raw_label, query) = rest
        .split_once('?')
        .ok_or_else(|| CryptoError::InvalidFormat("missing otpauth query".into()))?;

    let label = percent_decode(raw_label);
    let (mut issuer, account_name) = match label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), label.trim().to_string()),
    };

    let mut secret = String::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("secret") {
                secret = percent_decode(v).trim().to_ascii_uppercase();
            } else if k.eq_ignore_ascii_case("issuer") && issuer.is_empty() {
                issuer = percent_decode(v).trim().to_string();
            }
        }
    }
    if secret.is_empty() {
        return Err(CryptoError::InvalidFormat("missing secret parameter in otpauth URI".into()));
    }
    let _ = decode_base32(&secret)?;
    if issuer.is_empty() {
        issuer = if account_name.is_empty() {
            "2FA Account".into()
        } else {
            account_name.clone()
        };
    }

    Ok(ParsedOtpAccount {
        issuer,
        account_name,
        secret_base32: secret,
    })
}

/// Decodes Google Authenticator's `otpauth-migration://offline?data=<base64>` protobuf payload.
fn parse_google_migration_uri(uri: &str) -> Result<Vec<ParsedOtpAccount>, CryptoError> {
    let (_, query) = uri
        .split_once('?')
        .ok_or_else(|| CryptoError::InvalidFormat("missing data query in migration URI".into()))?;
    let mut b64_data = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("data") {
                b64_data = Some(percent_decode(v));
                break;
            }
        }
    }
    let b64 = b64_data
        .ok_or_else(|| CryptoError::InvalidFormat("missing data param in migration URI".into()))?;
    let bytes = decode_base64(&b64)?;

    let mut accounts = Vec::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let tag = read_varint(&bytes, &mut idx)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                // OtpParameters submessage
                let len = read_varint(&bytes, &mut idx)? as usize;
                if idx + len > bytes.len() {
                    return Err(CryptoError::InvalidFormat("truncated migration payload".into()));
                }
                if let Ok(acct) = parse_otp_parameters_proto(&bytes[idx..idx + len]) {
                    accounts.push(acct);
                }
                idx += len;
            }
            (_, 0) => {
                let _ = read_varint(&bytes, &mut idx)?;
            }
            (_, 2) => {
                let len = read_varint(&bytes, &mut idx)? as usize;
                idx = (idx + len).min(bytes.len());
            }
            _ => break,
        }
    }
    if accounts.is_empty() {
        return Err(CryptoError::InvalidFormat(
            "no TOTP accounts found in Google Authenticator export".into(),
        ));
    }
    Ok(accounts)
}

fn parse_otp_parameters_proto(buf: &[u8]) -> Result<ParsedOtpAccount, CryptoError> {
    let mut secret_bytes = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut idx = 0usize;

    while idx < buf.len() {
        let tag = read_varint(buf, &mut idx)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                let len = read_varint(buf, &mut idx)? as usize;
                if idx + len > buf.len() {
                    return Err(CryptoError::InvalidFormat("truncated secret".into()));
                }
                secret_bytes = buf[idx..idx + len].to_vec();
                idx += len;
            }
            (2, 2) => {
                let len = read_varint(buf, &mut idx)? as usize;
                if idx + len <= buf.len() {
                    name = String::from_utf8_lossy(&buf[idx..idx + len]).to_string();
                }
                idx = (idx + len).min(buf.len());
            }
            (3, 2) => {
                let len = read_varint(buf, &mut idx)? as usize;
                if idx + len <= buf.len() {
                    issuer = String::from_utf8_lossy(&buf[idx..idx + len]).to_string();
                }
                idx = (idx + len).min(buf.len());
            }
            (_, 0) => {
                let _ = read_varint(buf, &mut idx)?;
            }
            (_, 2) => {
                let len = read_varint(buf, &mut idx)? as usize;
                idx = (idx + len).min(buf.len());
            }
            _ => break,
        }
    }

    if secret_bytes.is_empty() {
        return Err(CryptoError::InvalidFormat("empty secret in OtpParameters".into()));
    }
    if issuer.is_empty() {
        if let Some((iss, acc)) = name.split_once(':') {
            issuer = iss.trim().to_string();
            name = acc.trim().to_string();
        } else {
            issuer = if name.is_empty() {
                "Google Auth".into()
            } else {
                name.clone()
            };
        }
    }

    Ok(ParsedOtpAccount {
        issuer,
        account_name: name,
        secret_base32: encode_base32(&secret_bytes),
    })
}

fn read_varint(buf: &[u8], idx: &mut usize) -> Result<u64, CryptoError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *idx < buf.len() {
        let b = buf[*idx];
        *idx += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err(CryptoError::InvalidFormat("varint overflow".into()));
        }
    }
    Err(CryptoError::InvalidFormat("unexpected EOF in varint".into()))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn decode_base64(input: &str) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '=' {
            continue;
        }
        let v: u32 = match ch {
            'A'..='Z' => (ch as u32) - ('A' as u32),
            'a'..='z' => (ch as u32) - ('a' as u32) + 26,
            '0'..='9' => (ch as u32) - ('0' as u32) + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            _ => return Err(CryptoError::InvalidFormat("invalid base64 in migration URI".into())),
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn encode_base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Computes the current 6-digit TOTP code and remaining seconds in the 30-second window.
/// Accepts either a Base32 secret (e.g. `JBSWY3DPEHPK3PXP`) or an `otpauth://totp/...` URI.
pub fn generate_totp(secret_or_uri: &str, unix_secs: u64) -> Result<(String, u64), CryptoError> {
    let raw_secret = extract_secret_str(secret_or_uri);
    let key = decode_base32(raw_secret)?;
    if key.is_empty() {
        return Err(CryptoError::InvalidFormat("empty TOTP secret".into()));
    }

    let counter = unix_secs / TOTP_STEP_SECS;
    let remaining = TOTP_STEP_SECS - (unix_secs % TOTP_STEP_SECS);
    let mac = hmac_sha1(&key, &counter.to_be_bytes());

    let offset = (mac[19] & 0x0f) as usize;
    let binary = (((mac[offset] & 0x7f) as u32) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    let code = binary % 1_000_000;
    Ok((format!("{code:06}"), remaining))
}

fn extract_secret_str(input: &str) -> &str {
    let trimmed = input.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        if let Some((_, query)) = trimmed.split_once('?') {
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k.eq_ignore_ascii_case("secret") {
                        return v;
                    }
                }
            }
        }
    }
    trimmed
}

fn decode_base32(input: &str) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for ch in input.chars() {
        if ch.is_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => {
                return Err(CryptoError::InvalidFormat(format!(
                    "invalid Base32 character in TOTP secret: {ch:?}"
                )));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha1(key);
        k_block[..20].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Vec::with_capacity(BLOCK_SIZE + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1(&inner);

    let mut outer = Vec::with_capacity(BLOCK_SIZE + 20);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

/// Minimal FIPS 180-4 SHA-1 used strictly for RFC 6238 TOTP compatibility.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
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
