use kokuin_crypto::composite;
use serde_json::Value;

fn vectors() -> Vec<Value> {
    serde_json::from_str::<Value>(include_str!(
        "../../../packages/crypto-conformance/vectors/composite.json"
    ))
    .unwrap()["vectors"]
        .as_array()
        .unwrap()
        .clone()
}

fn bytes(vector: &Value, field: &str) -> Vec<u8> {
    hex::decode(vector[field].as_str().unwrap()).unwrap()
}

#[test]
fn shared_known_answers() {
    let vectors = vectors();
    for vector in &vectors {
        let name = vector["name"].as_str().unwrap();
        let seed: [u8; 64] = bytes(vector, "seed").try_into().unwrap();
        let message = bytes(vector, "message");
        let key = bytes(vector, "publicKey");
        let signature = bytes(vector, "signature");
        let valid = vector["valid"].as_bool().unwrap();
        assert_eq!(
            composite::verify(&signature, &message, &key),
            valid,
            "{name}"
        );
        if valid {
            assert_eq!(composite::public_key(&seed).as_slice(), key, "{name}");
        }
        if vector["deterministic"] == true {
            assert_eq!(
                composite::sign(&seed, &message).as_slice(),
                signature,
                "{name}"
            );
        }
        let reference = vectors
            .iter()
            .find(|candidate| {
                candidate["deterministic"] == true
                    && candidate["seed"] == vector["seed"]
                    && candidate["message"] == vector["message"]
            })
            .unwrap();
        assert_eq!(
            composite::sign(&seed, &message).as_slice(),
            bytes(reference, "signature"),
            "{name}: deterministic signing"
        );
    }
}
