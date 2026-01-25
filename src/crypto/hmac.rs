//! HMAC-SHA256 implementation (no external crates).
//!
//! HMAC is a "keyed hash" (message authentication code).
//! For SHA-256, block size = 64 bytes.
//!
//! Spec formula:
//!   HMAC(k, m) = SHA256((k ⊕ opad) || SHA256((k ⊕ ipad) || m))
//!
//! Where:
//! - ipad is byte 0x36 repeated to block size
//! - opad is byte 0x5c repeated to block size
//! - || means concatenation
//! - ⊕ means XOR
//!
//! This is what JWT HS256 uses for signature.

use super::sha256::sha256;

/// SHA-256 block size in bytes.
const BLOCK_SIZE: usize = 64;

/// Inner padding constant for HMAC.
const IPAD: u8 = 0x36;

/// Outer padding constant for HMAC.
const OPAD: u8 = 0x5c;

/// Compute HMAC-SHA256(key, message).
///
/// # Steps
/// 1) Normalize the key to exactly 64 bytes:
///    - If key length > 64: key = SHA256(key) then pad with zeros to 64
///    - Else: pad key with zeros to 64
/// 2) Build inner pad: k_ipad = (k0 XOR 0x36)
/// 3) inner_hash = SHA256(k_ipad || message)
/// 4) Build outer pad: k_opad = (k0 XOR 0x5c)
/// 5) final = SHA256(k_opad || inner_hash)
///
/// # Returns
/// 32-byte MAC.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    // ---- Step 1: Normalize key into k0[64] ----
    let mut k0 = [0u8; BLOCK_SIZE];

    if key.len() > BLOCK_SIZE {
        // If key is longer than block size, hash it down to 32 bytes
        let kh = sha256(key);
        k0[..32].copy_from_slice(&kh);
        // remaining bytes stay 0 (padding)
    } else {
        // If key shorter/equal, copy and pad with zeros
        k0[..key.len()].copy_from_slice(key);
    }

    // ---- Step 2: Create k_ipad and k_opad ----
    let mut k_ipad = [0u8; BLOCK_SIZE];
    let mut k_opad = [0u8; BLOCK_SIZE];

    for i in 0..BLOCK_SIZE {
        k_ipad[i] = k0[i] ^ IPAD;
        k_opad[i] = k0[i] ^ OPAD;
    }

    // ---- Step 3: inner_hash = SHA256(k_ipad || message) ----
    let mut inner_input = Vec::with_capacity(BLOCK_SIZE + message.len());
    inner_input.extend_from_slice(&k_ipad);
    inner_input.extend_from_slice(message);
    let inner_hash = sha256(&inner_input); // 32 bytes

    // ---- Step 4 & 5: final = SHA256(k_opad || inner_hash) ----
    let mut outer_input = Vec::with_capacity(BLOCK_SIZE + 32);
    outer_input.extend_from_slice(&k_opad);
    outer_input.extend_from_slice(&inner_hash);
    sha256(&outer_input)
}

#[cfg(test)]
mod tests {
    use super::hmac_sha256;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    #[test]
    fn test_hmac_sha256_rfc4231_case1() {
        // RFC 4231 - Test Case 1:
        // Key = 0x0b repeated 20 times
        // Data = "Hi There"
        // HMAC-SHA256 = b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
        let key = [0x0b_u8; 20];
        let data = b"Hi There";
        let mac = hmac_sha256(&key, data);
        assert_eq!(
            hex(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}
