//! RFC 4122 UUID parsing & V2Ray/VMess/VLESS string-to-UUIDv5(Nil) derivation
//! (`uuid.FromString` fallback to `uuid.NewV5(uuid.Nil, userId)` parity).

use sha1::{Digest, Sha1};

/// Parses a standard hex UUID (with or without hyphens/braces), falling back to
/// `UUIDv5(UUID::Nil, user_id)` when `user_id` is a non-UUID passphrase string,
/// matching `sing-vmess` / Xray `uuid.NewV5(uuid.Nil, userId)` bit-for-bit.
pub fn parse_user_uuid(user_id: &str) -> [u8; 16] {
    if let Some(parsed) = try_parse_uuid_hex(user_id) {
        return parsed;
    }
    uuid_v5_nil(user_id.as_bytes())
}

/// Strictly parses a 32-hex-digit (or hyphenated 36-char / braced 38-char) UUID.
pub fn try_parse_uuid_hex(input: &str) -> Option<[u8; 16]> {
    let trimmed = input.trim();
    let inner = if trimmed.len() == 38 && trimmed.starts_with('{') && trimmed.ends_with('}') {
        &trimmed[1..37]
    } else if let Some(rest) = trimmed.strip_prefix("urn:uuid:") {
        rest
    } else {
        trimmed
    };

    let mut hex_nibbles = [0u8; 32];
    if inner.len() == 36 {
        let bytes = inner.as_bytes();
        if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
            return None;
        }
        let mut idx = 0usize;
        for (pos, &b) in bytes.iter().enumerate() {
            if matches!(pos, 8 | 13 | 18 | 23) {
                continue;
            }
            hex_nibbles[idx] = decode_hex_nibble(b)?;
            idx += 1;
        }
    } else if inner.len() == 32 {
        for (idx, &b) in inner.as_bytes().iter().enumerate() {
            hex_nibbles[idx] = decode_hex_nibble(b)?;
        }
    } else {
        return None;
    }

    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (hex_nibbles[i * 2] << 4) | hex_nibbles[i * 2 + 1];
    }
    Some(out)
}

/// Computes RFC 4122 UUID version 5 in the `Nil` (`[0u8; 16]`) namespace.
pub fn uuid_v5_nil(name: &[u8]) -> [u8; 16] {
    let mut sha = Sha1::new();
    sha.update([0u8; 16]);
    sha.update(name);
    let digest = sha.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out[6] = (out[6] & 0x0f) | 0x50;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

pub fn format_uuid(uuid: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uuid[0],
        uuid[1],
        uuid[2],
        uuid[3],
        uuid[4],
        uuid[5],
        uuid[6],
        uuid[7],
        uuid[8],
        uuid[9],
        uuid[10],
        uuid[11],
        uuid[12],
        uuid[13],
        uuid[14],
        uuid[15],
    )
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_parse_and_v5_nil_fallback() {
        let u = parse_user_uuid("6ba7b810-9dad-11d1-80b4-00c04fd430c8");
        assert_eq!(format_uuid(&u), "6ba7b810-9dad-11d1-80b4-00c04fd430c8");

        let v5 = parse_user_uuid("example-passphrase");
        assert_eq!(v5[6] >> 4, 5);
        assert_eq!(v5[8] >> 6, 2);
        assert_eq!(v5, uuid_v5_nil(b"example-passphrase"));
    }
}
