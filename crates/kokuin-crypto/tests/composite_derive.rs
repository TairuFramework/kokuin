use kokuin_crypto::composite;
use serde_json::Value;

#[test]
fn composite_derive_shared_vectors() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../packages/crypto/test/fixtures/composite-derive.json"
    ))
    .unwrap();
    for vector in corpus["vectors"].as_array().unwrap() {
        let bytes = |field: &str| hex::decode(vector[field].as_str().unwrap()).unwrap();
        let seed: [u8; 32] = bytes("seed").try_into().unwrap();
        let (private_key, public_key) = composite::derive_from_seed(&seed);
        assert_eq!(
            private_key.as_slice(),
            bytes("privateKey"),
            "{}",
            vector["name"]
        );
        assert_eq!(
            public_key.as_slice(),
            bytes("publicKey"),
            "{}",
            vector["name"]
        );
        assert_ne!(&private_key[32..], &seed);
    }
}
