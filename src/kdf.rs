//! VMess AEAD recursive HMAC-SHA256 KDF and domain-separation salts
//! (migrated & extended from `hiddify-vmess`).

use sha2::{Digest, Sha256};

pub const KDF_SALT_VMESS_AEAD_KDF: &[u8] = b"VMess AEAD KDF";
pub const KDF_SALT_AUTH_ID_ENCRYPTION_KEY: &[u8] = b"AES Auth ID Encryption";
pub const KDF_SALT_AEAD_RESP_HEADER_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub const KDF_SALT_AEAD_RESP_HEADER_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub const KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY: &[u8] = b"AEAD Resp Header Key";
pub const KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV: &[u8] = b"AEAD Resp Header IV";
pub const KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY: &[u8] = b"VMess Header AEAD Key";
pub const KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_IV: &[u8] = b"VMess Header AEAD Nonce";
pub const KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub const KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
pub const KDF_SALT_AUTH_LEN: &[u8] = b"auth_len";

enum HmacChain<'a> {
    Sha256,
    Nested {
        parent: &'a HmacChain<'a>,
        key: &'a [u8],
    },
}

impl<'a> HmacChain<'a> {
    fn hash(&self, chunks: &[&[u8]]) -> [u8; 32] {
        match self {
            HmacChain::Sha256 => {
                let mut h = Sha256::new();
                for c in chunks {
                    h.update(c);
                }
                h.finalize().into()
            }
            HmacChain::Nested { parent, key } => {
                let mut k_block = [0u8; 64];
                if key.len() > 64 {
                    let hashed = parent.hash(&[key]);
                    k_block[..32].copy_from_slice(&hashed);
                } else {
                    k_block[..key.len()].copy_from_slice(key);
                }
                let mut ipad = [0x36u8; 64];
                let mut opad = [0x5cu8; 64];
                for i in 0..64 {
                    ipad[i] ^= k_block[i];
                    opad[i] ^= k_block[i];
                }
                let mut inner_chunks = Vec::with_capacity(chunks.len() + 1);
                inner_chunks.push(&ipad[..]);
                inner_chunks.extend_from_slice(chunks);
                let inner = parent.hash(&inner_chunks);
                parent.hash(&[&opad[..], &inner[..]])
            }
        }
    }
}

fn eval_recursive(levels: &[&[u8]], key: &[u8]) -> [u8; 32] {
    fn go(levels: &[&[u8]], idx: usize, parent: &HmacChain<'_>, data: &[u8]) -> [u8; 32] {
        if idx == levels.len() {
            return parent.hash(&[data]);
        }
        let next = HmacChain::Nested {
            parent,
            key: levels[idx],
        };
        go(levels, idx + 1, &next, data)
    }
    let root = HmacChain::Sha256;
    go(levels, 0, &root, key)
}

/// Exact equivalent of VMess AEAD recursive HMAC-SHA256 KDF: `KDF(key, salt, path...)`.
pub fn kdf(key: &[u8], salt: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut levels = Vec::with_capacity(2 + path.len());
    levels.push(KDF_SALT_VMESS_AEAD_KDF);
    levels.push(salt);
    levels.extend_from_slice(path);
    eval_recursive(&levels, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_deterministic_and_path_sensitive() {
        let k = [0x42u8; 16];
        let a = kdf(&k, KDF_SALT_AUTH_ID_ENCRYPTION_KEY, &[]);
        let b = kdf(&k, KDF_SALT_AUTH_ID_ENCRYPTION_KEY, &[]);
        assert_eq!(a, b);

        let c = kdf(&k, KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY, &[&[1u8; 16], &[2u8; 8]]);
        let d = kdf(&k, KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY, &[&[1u8; 16], &[3u8; 8]]);
        assert_ne!(a, c);
        assert_ne!(c, d);
    }
}
