//! HS256 JWT creation & verification (no external crates).
//!
//! HS256 = HMAC-SHA256
//! JWT format: base64url(header) + "." + base64url(payload) + "." + base64url(signature)
//!
//! Notes:
//! - This module does NOT build JSON for you; you pass header_json/payload_json bytes.
//! - Verification checks signature integrity only (not exp/iat validation). You can add that later.

use crate::crypto::hmac::hmac_sha256;
use crate::jwt::base64url::base64url_decode;
use crate::jwt::base64url::base64url_encode;

/// Verify HS256 signature + validate `exp` claim (if present).
///
/// Rules:
/// - Signature must be valid
/// - If `exp` exists: now must be < exp
/// - If `exp` missing: token is treated as valid (you can change policy if you want)
pub fn jwt_hs256_verify_with_exp(token: &str, secret: &[u8]) -> Result<(), String> {
    // 1) signature verify
    if !jwt_hs256_verify(token, secret) {
        return Err("Invalid signature".into());
    }

    // 2) decode payload
    let (_header, payload_bytes) = jwt_decode_header_payload(token)?;
    let payload_str =
        String::from_utf8(payload_bytes).map_err(|_| "Payload is not valid UTF-8".to_string())?;

    // 3) exp validation (if claim exists)
    if let Some(exp) = extract_u64_claim(&payload_str, "exp") {
        let now = unix_time_now_secs();
        if now >= exp {
            return Err(format!("Token expired (now={}, exp={})", now, exp));
        }
    }

    Ok(())
}

/// Split JWT into (header_json, payload_json, signature_b64) and decode header/payload.
///
/// Returns decoded JSON bytes (not parsed JSON).
pub fn jwt_decode_header_payload(token: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut it = token.split('.');
    let header_b64 = it.next().ok_or("Missing header")?;
    let payload_b64 = it.next().ok_or("Missing payload")?;
    let _sig_b64 = it.next().ok_or("Missing signature")?;

    // Ensure exactly 3 parts
    if it.next().is_some() {
        return Err("Invalid JWT: more than 3 parts".into());
    }

    let header = base64url_decode(header_b64)?;
    let payload = base64url_decode(payload_b64)?;
    Ok((header, payload))
}
fn unix_time_now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Extract a numeric claim like `"exp": 1700000000` from a JSON payload string.
/// This is a minimal parser (works for simple JWT payload JSON).
fn extract_u64_claim(payload_json: &str, key: &str) -> Option<u64> {
    // find `"key"`
    let needle = format!("\"{}\"", key);
    let pos = payload_json.find(&needle)?;

    // find ':' after the key
    let after_key = &payload_json[pos + needle.len()..];
    let colon_pos = after_key.find(':')?;
    let mut s = after_key[colon_pos + 1..].trim_start();

    // optional quotes are NOT expected for numeric exp, but we handle spaces.
    // read consecutive digits
    let mut end = 0usize;
    for (i, ch) in s.char_indices() {
        if ch.is_ascii_digit() {
            end = i + ch.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    s[..end].parse::<u64>().ok()
}

/// Create an HS256 JWT from raw JSON bytes.
///
/// # Inputs
/// - `header_json`: e.g. br#"{"alg":"HS256","typ":"JWT"}"#
/// - `payload_json`: e.g. br#"{"sub":"123","role":"admin"}"#
/// - `secret`: shared secret bytes
///
/// # Output
/// JWT compact string: header.payload.signature
pub fn jwt_hs256_sign(header_json: &[u8], payload_json: &[u8], secret: &[u8]) -> String {
    // 1) Base64URL encode header & payload
    let header_b64 = base64url_encode(header_json);
    let payload_b64 = base64url_encode(payload_json);

    // 2) Data to sign = "header.payload"
    let mut signing_input = String::with_capacity(header_b64.len() + 1 + payload_b64.len());
    signing_input.push_str(&header_b64);
    signing_input.push('.');
    signing_input.push_str(&payload_b64);

    // 3) Signature = HMAC-SHA256(secret, signing_input_bytes)
    let sig = hmac_sha256(secret, signing_input.as_bytes());

    // 4) Base64URL encode signature bytes
    let sig_b64 = base64url_encode(&sig);

    // 5) Final token = signing_input + "." + sig_b64
    let mut token = String::with_capacity(signing_input.len() + 1 + sig_b64.len());
    token.push_str(&signing_input);
    token.push('.');
    token.push_str(&sig_b64);
    token
}

/// Verify an HS256 JWT signature (integrity check).
///
/// # What it checks
/// - Token has exactly 3 parts
/// - Signature matches HMAC-SHA256(secret, "header.payload")
///
/// # What it does NOT check (you can add later)
/// - exp, nbf, iat, iss, aud, etc.
///
/// Returns `true` if signature is valid.
pub fn jwt_hs256_verify(token: &str, secret: &[u8]) -> bool {
    // Split into 3 parts
    let mut it = token.split('.');
    let header_b64 = match it.next() {
        Some(v) if !v.is_empty() => v,
        _ => return false,
    };
    let payload_b64 = match it.next() {
        Some(v) if !v.is_empty() => v,
        _ => return false,
    };
    let sig_b64 = match it.next() {
        Some(v) if !v.is_empty() => v,
        _ => return false,
    };
    // Ensure no extra parts
    if it.next().is_some() {
        return false;
    }

    // Rebuild signing input
    let mut signing_input = String::with_capacity(header_b64.len() + 1 + payload_b64.len());
    signing_input.push_str(header_b64);
    signing_input.push('.');
    signing_input.push_str(payload_b64);

    // Recompute signature
    let expected_sig = hmac_sha256(secret, signing_input.as_bytes());
    let expected_sig_b64 = base64url_encode(&expected_sig);

    // Constant-time compare (prevents timing leaks)
    constant_time_eq(expected_sig_b64.as_bytes(), sig_b64.as_bytes())
}

/// Constant-time equality check for byte slices.
/// Returns true only if lengths match and all bytes match.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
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
