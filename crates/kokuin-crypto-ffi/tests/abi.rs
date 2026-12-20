use kokuin_crypto_ffi::{CryptoBuffer, CryptoSlice, kokuin_crypto_execute, kokuin_crypto_free};

fn slice(bytes: &[u8]) -> CryptoSlice {
    CryptoSlice {
        data: bytes.as_ptr(),
        len: bytes.len(),
    }
}
fn empty() -> CryptoSlice {
    CryptoSlice {
        data: std::ptr::null(),
        len: 0,
    }
}

#[test]
fn hashes_empty_null_slice_and_releases_owned_output() {
    let mut output = CryptoBuffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    let status = unsafe { kokuin_crypto_execute(3, 0, empty(), empty(), empty(), 32, &mut output) };
    assert_eq!(status, 0);
    let bytes = unsafe { std::slice::from_raw_parts(output.data, output.len) };
    assert_eq!(&bytes[..4], &[0xaf, 0x13, 0x49, 0xb9]);
    unsafe { kokuin_crypto_free(output) };
}

#[test]
fn rejects_bad_descriptors_algorithms_and_output_lengths() {
    let mut output = CryptoBuffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    let invalid = CryptoSlice {
        data: std::ptr::null(),
        len: 1,
    };
    for (op, alg, input, len) in [
        (3, 0, invalid, 32),
        (2, 99, empty(), 0),
        (1, 99, empty(), 0),
        (3, 0, empty(), 0),
        (99, 0, empty(), 32),
    ] {
        assert_ne!(
            unsafe { kokuin_crypto_execute(op, alg, empty(), input, empty(), len, &mut output) },
            0
        );
        assert!(output.data.is_null());
        assert_eq!(output.len, 0);
    }
}

#[test]
fn malformed_signatures_are_false_rather_than_request_errors() {
    let mut output = CryptoBuffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe { kokuin_crypto_execute(2, 1, slice(&[0; 32]), empty(), empty(), 0, &mut output) },
        0
    );
    assert_eq!(unsafe { *output.data }, 0);
    unsafe { kokuin_crypto_free(output) };
}

#[test]
fn composite_round_trips_through_abi_two() {
    assert_eq!(kokuin_crypto_ffi::kokuin_crypto_abi_version(), 2);
    let seed = [7; 64];
    let message = b"composite FFI";
    let key = kokuin_crypto::composite::public_key(&seed);
    let mut output = CryptoBuffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe {
            kokuin_crypto_execute(1, 3, slice(&seed), slice(message), empty(), 0, &mut output)
        },
        0
    );
    let mut signature = unsafe { std::slice::from_raw_parts(output.data, output.len) }.to_vec();
    unsafe { kokuin_crypto_free(output) };
    let mut output;
    for valid in [true, false] {
        output = CryptoBuffer {
            data: std::ptr::null_mut(),
            len: 0,
        };
        if !valid {
            signature[0] ^= 1;
        }
        assert_eq!(
            unsafe {
                kokuin_crypto_execute(
                    2,
                    3,
                    slice(&key),
                    slice(message),
                    slice(&signature),
                    0,
                    &mut output,
                )
            },
            0
        );
        assert_eq!(unsafe { *output.data }, u8::from(valid));
        unsafe { kokuin_crypto_free(output) };
    }
    output = CryptoBuffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    assert_ne!(
        unsafe {
            kokuin_crypto_execute(
                1,
                3,
                slice(&seed[..32]),
                slice(message),
                empty(),
                0,
                &mut output,
            )
        },
        0
    );
}

#[test]
fn composite_derive_shared_vectors() {
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../packages/crypto/test/fixtures/composite-derive.json"
    ))
    .unwrap();
    for vector in corpus["vectors"].as_array().unwrap() {
        let bytes = |field: &str| hex::decode(vector[field].as_str().unwrap()).unwrap();
        let seed = bytes("seed");
        let mut output = CryptoBuffer {
            data: std::ptr::null_mut(),
            len: 0,
        };
        assert_eq!(
            unsafe { kokuin_crypto_execute(7, 3, slice(&seed), empty(), empty(), 0, &mut output) },
            0
        );
        assert_eq!(
            unsafe { std::slice::from_raw_parts(output.data, output.len) },
            [bytes("privateKey"), bytes("publicKey")].concat()
        );
        unsafe { kokuin_crypto_free(output) };
    }
    for (algorithm, length, expected) in
        [(3, 31, 2), (3, 33, 2), (0, 32, 1), (1, 32, 1), (2, 32, 1)]
    {
        let seed = vec![0; length];
        let mut output = CryptoBuffer {
            data: std::ptr::dangling_mut(),
            len: 99,
        };
        assert_eq!(
            unsafe {
                kokuin_crypto_execute(7, algorithm, slice(&seed), empty(), empty(), 0, &mut output)
            },
            expected
        );
        assert!(output.data.is_null());
        assert_eq!(output.len, 0);
    }
}
