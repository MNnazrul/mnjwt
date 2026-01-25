//! HS256 JWT creation & verification (no external crates).
//!
//! HS256 = HMAC-SHA256
//! JWT format: base64url(header) + "." + base64url(payload) + "." + base64url(signature)
//!
//! Notes:
//! - This module does NOT build JSON for you; you pass header_json/payload_json bytes.
//! - Verification checks signature integrity only (not exp/iat validation). You can add that later.

use crate::crypto::hmac::hmac_sha256;
use crate::jwt::base64url::base64url_encode;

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
    use super::{jwt_hs256_sign, jwt_hs256_verify};

    #[test]
    fn sign_and_verify_ok() {
        let header = br#"{"alg":"HS256","typ":"JWT"}"#;
        let payload = br#"{"sub":"123","role":"admin"}"#;
        let secret = b"super_secret_key";

        let token = jwt_hs256_sign(header, payload, secret);
        assert!(jwt_hs256_verify(&token, secret));
    }

    #[test]
    fn verify_fails_if_modified() {
        let header = br#"{"alg":"HS256","typ":"JWT"}"#;
        let payload = br#"{"sub":"123","role":"admin"}"#;
        let secret = b"super_secret_key";

        let mut token = jwt_hs256_sign(header, payload, secret);
        // Tamper: change one character somewhere
        token.push('x');
        assert!(!jwt_hs256_verify(&token, secret));
    }
}
