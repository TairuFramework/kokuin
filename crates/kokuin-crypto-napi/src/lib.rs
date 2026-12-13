use kokuin_crypto::{Algorithm, SIGNATURE_ALGORITHMS, hash_blake3, sign as crypto_sign, verify};
use napi::bindgen_prelude::{AsyncTask, Uint8Array};
use napi::{Env, Error, Result, Task};
use napi_derive::napi;
use zeroize::Zeroizing;

#[napi]
pub const ABI_VERSION: u32 = 2;

fn algorithm(id: f64) -> Result<Algorithm> {
    SIGNATURE_ALGORITHMS
        .iter()
        .copied()
        .find(|algorithm| f64::from(algorithm.descriptor().abi_id) == id)
        .ok_or_else(|| Error::from_reason("unsupported algorithm ID"))
}

#[napi]
pub fn sign(id: f64, private_key: &[u8], message: &[u8]) -> Result<Uint8Array> {
    crypto_sign(algorithm(id)?, private_key, message)
        .map(Uint8Array::from)
        .map_err(|_| Error::from_reason("invalid signing request"))
}

#[napi(js_name = "verify")]
pub fn verify_one(id: f64, signature: &[u8], message: &[u8], public_key: &[u8]) -> Result<bool> {
    Ok(verify(algorithm(id)?, signature, message, public_key))
}

#[napi]
pub fn blake3(input: &[u8], length: u32) -> Result<Uint8Array> {
    hash_blake3(input, length as usize)
        .map(Uint8Array::from)
        .map_err(|_| Error::from_reason("invalid blake3 output length"))
}

pub struct SignBatch {
    items: Vec<(Algorithm, Zeroizing<Vec<u8>>, Vec<u8>)>,
}

impl Task for SignBatch {
    type Output = Vec<Vec<u8>>;
    type JsValue = Vec<Uint8Array>;

    fn compute(&mut self) -> Result<Self::Output> {
        self.items
            .iter()
            .map(|(algorithm, seed, message)| {
                crypto_sign(*algorithm, seed, message)
                    .map_err(|_| Error::from_reason("invalid signing request"))
            })
            .collect()
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output.into_iter().map(Uint8Array::from).collect())
    }
}

#[napi]
pub fn sign_batch(
    algorithms: Vec<f64>,
    seeds: Vec<Uint8Array>,
    messages: Vec<Uint8Array>,
) -> Result<AsyncTask<SignBatch>> {
    if seeds.len() != messages.len() || algorithms.len() != seeds.len() {
        return Err(Error::from_reason("seed and message counts differ"));
    }
    let items = algorithms
        .iter()
        .zip(seeds.iter().zip(messages.iter()))
        .map(|(id, (seed, message))| {
            Ok((
                algorithm(*id)?,
                Zeroizing::new(seed.to_vec()),
                message.to_vec(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(AsyncTask::new(SignBatch { items }))
}

struct VerifyItem {
    algorithm: Algorithm,
    signature: Vec<u8>,
    message: Vec<u8>,
    public_key: Vec<u8>,
}

pub struct VerifyBatch {
    items: Vec<VerifyItem>,
}

impl Task for VerifyBatch {
    type Output = Vec<bool>;
    type JsValue = Vec<bool>;

    fn compute(&mut self) -> Result<Self::Output> {
        Ok(self
            .items
            .iter()
            .map(|item| {
                verify(
                    item.algorithm,
                    &item.signature,
                    &item.message,
                    &item.public_key,
                )
            })
            .collect())
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

#[napi]
pub fn verify_batch(
    algorithms: Vec<f64>,
    signatures: Vec<Uint8Array>,
    messages: Vec<Uint8Array>,
    public_keys: Vec<Uint8Array>,
) -> Result<AsyncTask<VerifyBatch>> {
    let count = algorithms.len();
    if signatures.len() != count || messages.len() != count || public_keys.len() != count {
        return Err(Error::from_reason("verification field counts differ"));
    }
    let items = (0..count)
        .map(|index| {
            Ok(VerifyItem {
                algorithm: algorithm(algorithms[index])?,
                signature: signatures[index].to_vec(),
                message: messages[index].to_vec(),
                public_key: public_keys[index].to_vec(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(AsyncTask::new(VerifyBatch { items }))
}

pub struct Blake3Batch {
    inputs: Vec<Vec<u8>>,
    length: usize,
}

impl Task for Blake3Batch {
    type Output = Vec<Vec<u8>>;
    type JsValue = Vec<Uint8Array>;

    fn compute(&mut self) -> Result<Self::Output> {
        self.inputs
            .iter()
            .map(|input| {
                hash_blake3(input, self.length)
                    .map_err(|_| Error::from_reason("invalid blake3 output length"))
            })
            .collect()
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output.into_iter().map(Uint8Array::from).collect())
    }
}

#[napi]
pub fn blake3_batch(inputs: Vec<Uint8Array>, length: u32) -> AsyncTask<Blake3Batch> {
    AsyncTask::new(Blake3Batch {
        inputs: inputs.iter().map(|input| input.to_vec()).collect(),
        length: length as usize,
    })
}
