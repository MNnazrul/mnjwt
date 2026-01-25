//! Base64URL encoding (RFC 4648 "base64url") without padding.
//!
//! JWT uses Base64URL (not standard Base64) for header, payload, signature:
//! - URL-safe alphabet: '+' -> '-', '/' -> '_'
//! - No '=' padding at the end
//!
//! This module provides:
//! - `base64url_encode(bytes) -> String`

/// Base64URL alphabet (URL-safe).
const B64URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode raw bytes into Base64URL string (no padding '=').
///
/// # How it works
/// - Processes input in chunks of 3 bytes (24 bits)
/// - Splits into 4 groups of 6 bits
/// - Maps each 6-bit value to a character using the Base64URL alphabet
/// - If input length isn't a multiple of 3:
///   - remaining 1 byte -> output 2 chars (no '=' padding)
///   - remaining 2 bytes -> output 3 chars (no '=' padding)
///
/// # Examples
/// - b"f"   -> "Zg"
/// - b"fo"  -> "Zm8"
/// - b"foo" -> "Zm9v"
pub fn base64url_encode(input: &[u8]) -> String {
    // Upper bound: standard base64 outputs 4 chars per 3 bytes.
    // Without padding, output can be slightly shorter, but this capacity is safe.
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);

    let mut i = 0;
    while i + 3 <= input.len() {
        let b0 = input[i] as u32;
        let b1 = input[i + 1] as u32;
        let b2 = input[i + 2] as u32;

        let n = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[(n & 0x3f) as usize] as char);

        i += 3;
    }

    // Handle remainder (1 or 2 bytes)
    let rem = input.len() - i;
    if rem == 1 {
        let b0 = input[i] as u32;
        let n = b0 << 16;

        out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        // No '=' padding in Base64URL for JWT
    } else if rem == 2 {
        let b0 = input[i] as u32;
        let b1 = input[i + 1] as u32;
        let n = (b0 << 16) | (b1 << 8);

        out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 6) & 0x3f) as usize] as char);
        // No '=' padding
    }

    out
}

#[cfg(test)]
mod tests {
    use super::base64url_encode;

    #[test]
    fn test_base64url_vectors() {
        // Standard base64 vectors, but without '=' padding and with URL-safe alphabet.
        assert_eq!(base64url_encode(b""), "");
        assert_eq!(base64url_encode(b"f"), "Zg");
        assert_eq!(base64url_encode(b"fo"), "Zm8");
        assert_eq!(base64url_encode(b"foo"), "Zm9v");
        assert_eq!(base64url_encode(b"foob"), "Zm9vYg");
        assert_eq!(base64url_encode(b"fooba"), "Zm9vYmE");
        assert_eq!(base64url_encode(b"foobar"), "Zm9vYmFy");
    }
}
