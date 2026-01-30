use crate::crypto::hmac::hmac_sha256;
use crate::jwt::base64url::base64url_decode;
use crate::jwt::base64url::base64url_encode;

pub fn jwt_hs256_verify_with_exp(token: &str, secret: &[u8]) -> Result<(), String> {
    if !jwt_hs256_verify(token, secret) {
        return Err("Invalid signature".into());
    }

    let (_header, payload_bytes) = jwt_decode_header_payload(token)?;
    let payload_str =
        String::from_utf8(payload_bytes).map_err(|_| "Payload is not valid UTF-8".to_string())?;

    if let Some(exp) = extract_u64_claim(&payload_str, "exp") {
        let now = unix_time_now_secs();
        if now >= exp {
            return Err(format!("Token expired (now={}, exp={})", now, exp));
        }
    }

    Ok(())
}

pub fn jwt_decode_header_payload(token: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut it = token.split('.');
    let header_b64 = it.next().ok_or("Missing header")?;
    let payload_b64 = it.next().ok_or("Missing payload")?;
    let _sig_b64 = it.next().ok_or("Missing signature")?;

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

fn extract_u64_claim(payload_json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{}\"", key);
    let pos = payload_json.find(&needle)?;

    let after_key = &payload_json[pos + needle.len()..];
    let colon_pos = after_key.find(':')?;
    let s = after_key[colon_pos + 1..].trim_start();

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

pub fn jwt_hs256_sign(header_json: &[u8], payload_json: &[u8], secret: &[u8]) -> String {
    let header_b64 = base64url_encode(header_json);
    let payload_b64 = base64url_encode(payload_json);

    let mut signing_input = String::with_capacity(header_b64.len() + 1 + payload_b64.len());
    signing_input.push_str(&header_b64);
    signing_input.push('.');
    signing_input.push_str(&payload_b64);

    let sig = hmac_sha256(secret, signing_input.as_bytes());
    let sig_b64 = base64url_encode(&sig);

    let mut token = String::with_capacity(signing_input.len() + 1 + sig_b64.len());
    token.push_str(&signing_input);
    token.push('.');
    token.push_str(&sig_b64);
    token
}

pub fn jwt_hs256_verify(token: &str, secret: &[u8]) -> bool {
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
    if it.next().is_some() {
        return false;
    }

    let mut signing_input = String::with_capacity(header_b64.len() + 1 + payload_b64.len());
    signing_input.push_str(header_b64);
    signing_input.push('.');
    signing_input.push_str(payload_b64);

    let expected_sig = hmac_sha256(secret, signing_input.as_bytes());
    let expected_sig_b64 = base64url_encode(&expected_sig);

    constant_time_eq(expected_sig_b64.as_bytes(), sig_b64.as_bytes())
}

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
