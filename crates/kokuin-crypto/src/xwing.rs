use curve25519_dalek::montgomery::MontgomeryPoint;
use x_wing::{
    Ciphertext, DecapsulationKey, DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey,
    KeyExport, TryDecapsulate,
};
use zeroize::Zeroizing;

use crate::CryptoError;

pub fn xwing_derive_key_pair(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let seed: [u8; 32] = seed.try_into().map_err(|_| CryptoError::InvalidSeed)?;
    let key = DecapsulationKey::from(seed);
    Ok((
        key.as_bytes().to_vec(),
        key.encapsulation_key().to_bytes().to_vec(),
    ))
}

pub fn xwing_encapsulate(
    public_key: &[u8],
    randomness: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let public_key: &[u8; 1216] = public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let randomness: &[u8; 64] = randomness
        .try_into()
        .map_err(|_| CryptoError::InvalidRandomness)?;
    let mut point = [0; 32];
    point.copy_from_slice(&public_key[1184..]);
    let mut scalar = Zeroizing::new([0; 32]);
    scalar.copy_from_slice(&randomness[32..]);
    if MontgomeryPoint(point).mul_clamped(*scalar).to_bytes() == [0; 32] {
        return Err(CryptoError::InvalidPublicKey);
    }
    let key = EncapsulationKey::try_from(public_key.as_slice())
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let coins = Zeroizing::new((*randomness).into());
    let (enc, shared_secret) = key.encapsulate_deterministic(&coins);
    Ok((shared_secret.to_vec(), enc.to_vec()))
}

pub fn xwing_decapsulate(secret_key: &[u8], enc: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let seed: [u8; 32] = secret_key
        .try_into()
        .map_err(|_| CryptoError::InvalidSeed)?;
    let enc: &[u8; 1120] = enc
        .try_into()
        .map_err(|_| CryptoError::InvalidEncapsulation)?;
    let key = DecapsulationKeyRejectNonContrib::from(seed);
    key.try_decapsulate(&Ciphertext::from(*enc))
        .map(|shared_secret| shared_secret.to_vec())
        .map_err(|_| CryptoError::InvalidEncapsulation)
}
