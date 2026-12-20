use sha2::{Digest, Sha256};

use crate::TokenError;
use crate::peer4::{DEFAULT_MAX_DOC_SIZE, JSON_MULTICODEC};

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const MAX_ENCODE_BYTES: usize = DEFAULT_MAX_DOC_SIZE + JSON_MULTICODEC.len();
const MAX_DECODE_CHARS: usize = (MAX_ENCODE_BYTES * 138).div_ceil(100);

const BASE58_CHUNK_SIZE: usize = 9;
const BASE58_BASE: u128 = 58u128.pow(BASE58_CHUNK_SIZE as u32);
const BYTE_BASE: u128 = 1u128 << 64;

const MULTIBASE_BASE58BTC: char = 'z';
const MULTIHASH_SHA256_CODE: u8 = 0x12;
const MULTIHASH_SHA256_LENGTH: u8 = 0x20;

pub(crate) fn js_length(text: &str) -> usize {
    text.encode_utf16().count()
}

pub fn base58_encode(bytes: &[u8]) -> Result<String, TokenError> {
    if bytes.len() > MAX_ENCODE_BYTES {
        return Err(TokenError::invalid("invalid length"));
    }
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    let mut digits: Vec<u64> = Vec::new();
    for chunk in bytes[zeros..].chunks(8) {
        let factor = 1u128 << (chunk.len() * 8);
        let mut carry = chunk
            .iter()
            .fold(0u128, |value, &byte| value * 256 + u128::from(byte));
        for digit in &mut digits {
            carry += u128::from(*digit) * factor;
            *digit = (carry % BASE58_BASE) as u64;
            carry /= BASE58_BASE;
        }
        while carry > 0 {
            digits.push((carry % BASE58_BASE) as u64);
            carry /= BASE58_BASE;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len() * BASE58_CHUNK_SIZE);
    out.extend(std::iter::repeat_n('1', zeros));
    for (index, &digit) in digits.iter().enumerate().rev() {
        let mut value = digit;
        let mut chunk = [b'1'; BASE58_CHUNK_SIZE];
        for letter in chunk.iter_mut().rev() {
            *letter = ALPHABET[(value % 58) as usize];
            value /= 58;
        }
        let skip = if index == digits.len() - 1 {
            chunk.iter().take_while(|&&letter| letter == b'1').count()
        } else {
            0
        };
        out.extend(chunk[skip..].iter().map(|&letter| char::from(letter)));
    }
    Ok(out)
}

pub fn base58_decode(text: &str) -> Result<Vec<u8>, TokenError> {
    if js_length(text) > MAX_DECODE_CHARS {
        return Err(TokenError::invalid("invalid length"));
    }
    let mut values = Vec::with_capacity(text.len());
    for letter in text.chars() {
        let value = u8::try_from(letter)
            .ok()
            .and_then(|byte| ALPHABET.iter().position(|&candidate| candidate == byte));
        match value {
            Some(value) => values.push(value as u64),
            None => {
                let alphabet = std::str::from_utf8(ALPHABET).unwrap_or_default();
                return Err(TokenError::invalid(format!(
                    "Unknown letter \"{letter}\". Allowed: {alphabet}"
                )));
            }
        }
    }
    let zeros = values.iter().take_while(|&&value| value == 0).count();
    let mut bytes: Vec<u64> = Vec::new();
    for chunk in values[zeros..].chunks(BASE58_CHUNK_SIZE) {
        let factor = 58u128.pow(chunk.len() as u32);
        let mut carry = chunk
            .iter()
            .fold(0u128, |value, &digit| value * 58 + u128::from(digit));
        for byte in &mut bytes {
            carry += u128::from(*byte) * factor;
            *byte = (carry % BYTE_BASE) as u64;
            carry /= BYTE_BASE;
        }
        while carry > 0 {
            bytes.push((carry % BYTE_BASE) as u64);
            carry /= BYTE_BASE;
        }
    }
    let mut out = vec![0u8; zeros];
    for (index, &value) in bytes.iter().enumerate().rev() {
        let chunk = value.to_be_bytes();
        let skip = if index == bytes.len() - 1 {
            chunk.iter().take_while(|&&byte| byte == 0).count()
        } else {
            0
        };
        out.extend_from_slice(&chunk[skip..]);
    }
    Ok(out)
}

pub fn encode(bytes: &[u8]) -> Result<String, TokenError> {
    Ok(format!("{MULTIBASE_BASE58BTC}{}", base58_encode(bytes)?))
}

pub fn decode(value: &str) -> Result<Vec<u8>, TokenError> {
    let Some(prefix) = value.chars().next() else {
        return Err(TokenError::invalid(
            "Invalid multibase encoding: empty string",
        ));
    };
    if prefix != MULTIBASE_BASE58BTC {
        return Err(TokenError::invalid(format!(
            "Unsupported multibase prefix: {prefix}"
        )));
    }
    base58_decode(&value[1..])
}

pub fn multihash_sha256(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![MULTIHASH_SHA256_CODE, MULTIHASH_SHA256_LENGTH];
    out.extend_from_slice(&Sha256::digest(bytes));
    out
}

pub fn verify_multihash(multihash: &[u8], bytes: &[u8]) -> bool {
    multihash.len() == 2 + usize::from(MULTIHASH_SHA256_LENGTH)
        && multihash[0] == MULTIHASH_SHA256_CODE
        && multihash[1] == MULTIHASH_SHA256_LENGTH
        && multihash[2..] == Sha256::digest(bytes)[..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base58_round_trips_leading_zeros() {
        for (bytes, expected) in [
            (vec![], ""),
            (vec![0], "1"),
            (vec![0, 0, 0], "111"),
            (vec![0, 0, 1, 2, 255], "11LiA"),
        ] {
            assert_eq!(base58_encode(&bytes).unwrap(), expected);
            assert_eq!(base58_decode(expected).unwrap(), bytes);
        }
        let bytes = vec![255; 40];
        assert_eq!(
            base58_decode(&base58_encode(&bytes).unwrap()).unwrap(),
            bytes
        );
        assert_eq!(base58_encode(b"hello world").unwrap(), "StV1DL6CwTryKyV");
    }

    #[test]
    fn base58_limits_and_letters() {
        assert_eq!(
            base58_encode(&vec![1; MAX_ENCODE_BYTES + 1]),
            Err(TokenError::invalid("invalid length"))
        );
        assert!(base58_encode(&vec![1; MAX_ENCODE_BYTES]).is_ok());
        assert_eq!(
            base58_decode(&"2".repeat(MAX_DECODE_CHARS + 1)),
            Err(TokenError::invalid("invalid length"))
        );
        assert_eq!(
            base58_decode(&"1".repeat(MAX_DECODE_CHARS)).unwrap(),
            vec![0; MAX_DECODE_CHARS]
        );
        assert!(
            base58_decode("0")
                .unwrap_err()
                .to_string()
                .starts_with("Unknown letter \"0\". Allowed: 123")
        );
    }

    #[test]
    fn multibase_prefixes() {
        assert_eq!(
            decode(""),
            Err(TokenError::invalid(
                "Invalid multibase encoding: empty string"
            ))
        );
        assert_eq!(
            decode("m00"),
            Err(TokenError::invalid("Unsupported multibase prefix: m"))
        );
        assert_eq!(decode("z").unwrap(), Vec::<u8>::new());
    }
}
