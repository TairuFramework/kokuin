#pragma once
#include <stddef.h>
#include <stdint.h>
typedef int cx_err_t;
typedef struct { uint8_t d[32]; size_t d_len; } cx_ecfp_private_key_t;
typedef struct { uint8_t bytes[128]; } cx_hmac_sha256_t;
typedef cx_hmac_sha256_t cx_hmac_t;
#define CX_OK 0
#define CX_SHA512 0
#define CX_LAST 1
#define CX_NO_REINIT 2
#define CX_CURVE_Ed25519 0
#define HDW_ED25519_SLIP10 0
int cx_eddsa_sign_no_throw(const cx_ecfp_private_key_t *, int, const uint8_t *, size_t, uint8_t *, size_t);
int cx_hmac_sha256_init_no_throw(cx_hmac_sha256_t *, const uint8_t *, size_t);
int cx_hmac_no_throw(cx_hmac_t *, int, const uint8_t *, size_t, uint8_t *, size_t);
void cx_hash_sha256(const uint8_t *, size_t, uint8_t *, size_t);
