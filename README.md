# mnjwt

A zero-dependency JWT (JSON Web Token) implementation in Rust with HS256 (HMAC-SHA256) signing and verification.

## Features

- **Zero Dependencies**: Pure Rust implementation with no external crates
- **HS256 Algorithm**: HMAC-SHA256 signing and verification
- **Base64URL Encoding**: RFC 4648 compliant Base64URL encoding/decoding
- **Token Expiration**: Built-in `exp` claim validation
- **Constant-Time Comparison**: Prevents timing attacks during signature verification
- **Production-Ready**: Clean, efficient code following cryptographic best practices

## Architecture

```
mnjwt/
├── src/
│   ├── crypto/           # Cryptographic primitives
│   │   ├── sha256.rs     # SHA-256 hash implementation (FIPS 180-4)
│   │   └── hmac.rs       # HMAC-SHA256 implementation
│   └── jwt/              # JWT functionality
│       ├── base64url.rs  # Base64URL encoding/decoding
│       └── hs256.rs      # HS256 JWT signing & verification
```

## Usage

### Creating a JWT

```rust
use mnjwt::jwt::hs256::jwt_hs256_sign;

let header = br#"{"alg":"HS256","typ":"JWT"}"#;
let payload = br#"{"sub":"123","name":"John","exp":1735689600}"#;
let secret = b"your_secret_key";

let token = jwt_hs256_sign(header, payload, secret);
println!("JWT: {}", token);
```

### Verifying a JWT

```rust
use mnjwt::jwt::hs256::jwt_hs256_verify_with_exp;

let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...";
let secret = b"your_secret_key";

match jwt_hs256_verify_with_exp(token, secret) {
    Ok(_) => println!("Token is valid"),
    Err(e) => println!("Verification failed: {}", e),
}
```

### Running the Example

```bash
cargo run
```

The example demonstrates:
- Creating an expired token and verifying it fails
- Creating a valid token with 120-second expiration and verifying it succeeds

## API Reference

### `jwt_hs256_sign(header_json, payload_json, secret) -> String`

Creates an HS256 JWT from raw JSON bytes.

**Parameters:**
- `header_json`: Header JSON (e.g., `{"alg":"HS256","typ":"JWT"}`)
- `payload_json`: Payload JSON with claims
- `secret`: Shared secret key

**Returns:** JWT string in format `header.payload.signature`

### `jwt_hs256_verify_with_exp(token, secret) -> Result<(), String>`

Verifies JWT signature and validates expiration.

**Parameters:**
- `token`: JWT string to verify
- `secret`: Shared secret key

**Returns:** `Ok(())` if valid, `Err(msg)` if invalid or expired

**Validation Rules:**
- Signature must match HMAC-SHA256
- If `exp` claim exists, current time must be < `exp`
- If `exp` is missing, token is treated as valid

### `jwt_hs256_verify(token, secret) -> bool`

Verifies JWT signature only (no expiration check).

**Returns:** `true` if signature is valid

## Cryptographic Implementation

### SHA-256
- FIPS 180-4 compliant implementation
- 512-bit block processing with 64 rounds
- Initial hash values from square roots of primes
- Round constants from cube roots of primes

### HMAC-SHA256
- RFC 2104 compliant
- 64-byte block size
- Proper key normalization (hash if > 64 bytes)
- Inner and outer padding (0x36 and 0x5c)

### Base64URL
- RFC 4648 compliant
- URL-safe alphabet (A-Z, a-z, 0-9, -, _)
- No padding characters
- Invalid length detection (mod 4 == 1)

### Security Features
- Constant-time signature comparison
- Prevents timing attacks
- No external dependencies reduces attack surface

## Testing

Run the test suite:

```bash
cargo test
```

Tests include:
- Base64URL encoding/decoding roundtrip
- SHA-256 test vectors (empty string, "abc")
- HMAC-SHA256 RFC 4231 test vectors

## Building

```bash
cargo build --release
```

## License

This project is provided as-is for educational and production use.
