use ed25519_dalek::SigningKey;
use hmac::{Hmac, KeyInit, Mac};
use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::ed25519;

const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

fn representative(message: &[u8]) -> Vec<u8> {
    [PREFIX, LABEL, &[0], Sha512::digest(message).as_slice()].concat()
}

fn mldsa_seed(private_key: &[u8; 64]) -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0; 32]);
    seed.copy_from_slice(&private_key[..32]);
    seed
}

fn ed25519_key(private_key: &[u8; 64]) -> SigningKey {
    SigningKey::from_bytes(private_key[32..].try_into().expect("fixed seed length"))
}

pub fn derive_from_seed(seed: &[u8; 32]) -> ([u8; 64], [u8; 1984]) {
    const INFO: &[u8] = b"kokuin/composite/v1|ML-DSA-65-Ed25519";
    let mut extract = Hmac::<Sha256>::new_from_slice(&[]).expect("HMAC accepts empty salt");
    extract.update(seed);
    let mut prk = extract.finalize().into_bytes();
    let mut private_key = [0; 64];
    let mut previous = Zeroizing::new([0; 32]);
    for counter in 1..=2u8 {
        let mut expand = Hmac::<Sha256>::new_from_slice(&prk).expect("fixed PRK length");
        if counter > 1 {
            expand.update(previous.as_slice());
        }
        expand.update(INFO);
        expand.update(&[counter]);
        let mut block = expand.finalize().into_bytes();
        previous.copy_from_slice(&block);
        let offset = usize::from(counter - 1) * 32;
        private_key[offset..offset + 32].copy_from_slice(&block);
        zeroize::Zeroize::zeroize(block.as_mut_slice());
    }
    zeroize::Zeroize::zeroize(prk.as_mut_slice());
    let public_key = public_key(&private_key);
    (private_key, public_key)
}

pub fn public_key(private_key: &[u8; 64]) -> [u8; 1984] {
    let mut secret = Zeroizing::new([0; 4032]);
    let mut output = [0; 1984];
    let mut public = [0; 1952];
    ml_dsa_65::portable::generate_key_pair_mut(*mldsa_seed(private_key), &mut secret, &mut public);
    output[..1952].copy_from_slice(&public);
    output[1952..].copy_from_slice(ed25519_key(private_key).verifying_key().as_bytes());
    output
}

pub fn sign(private_key: &[u8; 64], message: &[u8]) -> [u8; 3373] {
    let mut secret = Zeroizing::new([0; 4032]);
    let mut public = [0; 1952];
    ml_dsa_65::portable::generate_key_pair_mut(*mldsa_seed(private_key), &mut secret, &mut public);
    let input = representative(message);
    let mut signature = [0; 3309];
    ml_dsa_65::portable::sign_mut(&secret, &input, LABEL, [0; 32], &mut signature)
        .expect("ML-DSA signing failed");
    let mut output = [0; 3373];
    output[..3309].copy_from_slice(&signature);
    output[3309..].copy_from_slice(
        &ed25519::sign_ed25519(&private_key[32..], &input).expect("fixed Ed25519 seed length"),
    );
    output
}

pub fn verify(signature: &[u8], message: &[u8], public_key: &[u8]) -> bool {
    if signature.len() != 3373 || public_key.len() != 1984 {
        return false;
    }
    let input = representative(message);
    if !ed25519::verify(&signature[3309..], &input, &public_key[1952..]) {
        return false;
    }
    let public =
        MLDSA65VerificationKey::new(public_key[..1952].try_into().expect("checked length"));
    let signature = MLDSA65Signature::new(signature[..3309].try_into().expect("checked length"));
    ml_dsa_65::verify(&public, &input, LABEL, &signature).is_ok()
}
