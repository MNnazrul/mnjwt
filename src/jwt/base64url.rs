//! Base64URL (RFC 4648) encode/decode without padding.
//!
//! JWT uses Base64URL:
//! - Alphabet: A-Z a-z 0-9 - _
//! - No '=' padding

const B64URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode bytes -> Base64URL string (no padding).
pub fn base64url_encode(input: &[u8]) -> String {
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

    let rem = input.len() - i;
    if rem == 1 {
        let b0 = input[i] as u32;
        let n = b0 << 16;
        out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let b0 = input[i] as u32;
        let b1 = input[i + 1] as u32;
        let n = (b0 << 16) | (b1 << 8);
        out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 6) & 0x3f) as usize] as char);
    }

    out
}

/// Decode Base64URL string (no padding) -> bytes.
///
/// Returns Err if the input contains invalid characters or invalid length.
///
/// # Rules
/// - Valid chars: A-Z a-z 0-9 '-' '_'
/// - Length mod 4 cannot be 1 (invalid in base64)
pub fn base64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();

    // base64 length mod 4 == 1 is invalid
    match bytes.len() % 4 {
        1 => return Err("Invalid Base64URL length (mod 4 == 1)".into()),
        _ => {}
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);

    // helper: map one base64url char to 0..63
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }

    let mut i = 0;
    // Process full 4-char blocks
    while i + 4 <= bytes.len() {
        let v0 = val(bytes[i]).ok_or("Invalid Base64URL char")? as u32;
        let v1 = val(bytes[i + 1]).ok_or("Invalid Base64URL char")? as u32;
        let v2 = val(bytes[i + 2]).ok_or("Invalid Base64URL char")? as u32;
        let v3 = val(bytes[i + 3]).ok_or("Invalid Base64URL char")? as u32;

        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;

        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);

        i += 4;
    }

    // Handle remainder (2 or 3 chars)
    let rem = bytes.len() - i;
    if rem == 2 {
        let v0 = val(bytes[i]).ok_or("Invalid Base64URL char")? as u32;
        let v1 = val(bytes[i + 1]).ok_or("Invalid Base64URL char")? as u32;

        // 12 bits -> 1 byte
        let n = (v0 << 18) | (v1 << 12);
        out.push(((n >> 16) & 0xff) as u8);
    } else if rem == 3 {
        let v0 = val(bytes[i]).ok_or("Invalid Base64URL char")? as u32;
        let v1 = val(bytes[i + 1]).ok_or("Invalid Base64URL char")? as u32;
        let v2 = val(bytes[i + 2]).ok_or("Invalid Base64URL char")? as u32;

        // 18 bits -> 2 bytes
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
    }

    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::{base64url_decode, base64url_encode};

    #[test]
    fn roundtrip() {
        let inputs: &[&[u8]] = &[b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"];

        for &inp in inputs {
            let enc = base64url_encode(inp);
            let dec = base64url_decode(&enc).unwrap();
            assert_eq!(dec, inp);
        }
    }
}
