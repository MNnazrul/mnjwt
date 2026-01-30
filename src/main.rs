use mnjwt::jwt::hs256::{jwt_hs256_sign, jwt_hs256_verify_with_exp};

fn unix_now() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn main() {
    let header = br#"{"alg":"HS256","typ":"JWT"}"#;
    let secret = b"my_super_secret_key_change_me";

    // 1) Expired token
    let payload_expired = br#"{"sub":"123","name":"Mehedi","exp":1}"#;
    let token_expired = jwt_hs256_sign(header, payload_expired, secret);

    println!("Expired token:\n{}\n", token_expired);
    println!(
        "verify_with_exp(expired) = {:?}\n",
        jwt_hs256_verify_with_exp(&token_expired, secret)
    );

    // 2) Valid token (exp = now + 120 seconds)
    let exp = unix_now() + 120;
    let payload_valid = format!(r#"{{"sub":"123","name":"Mehedi","exp":{}}}"#, exp);
    let token_valid = jwt_hs256_sign(header, payload_valid.as_bytes(), secret);

    println!("Valid token:\n{}\n", token_valid);
    println!(
        "verify_with_exp(valid) = {:?}\n",
        jwt_hs256_verify_with_exp(&token_valid, secret)
    );
}
