use mnjwt::crypto::hmac::hmac_sha256;
use mnjwt::jwt::base64url::base64url_encoded;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn main() {
    let key = b"secret";
    let msg = b"hello";
    let mac = hmac_sha256(key, msg);
    println!("HMAC-SHA256 = {}", to_hex(&mac));

    println!("{}", base64url_encoded(br#"{"alg":"HS256","typ":"JWT"}"#));
}
