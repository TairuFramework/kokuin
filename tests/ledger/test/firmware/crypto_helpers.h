#pragma once
#include "cx.h"
int bip32_derive_with_seed_init_privkey_256(int, int, const uint32_t *, uint8_t, cx_ecfp_private_key_t *, void *, void *, int);
int bip32_derive_with_seed_get_pubkey_256(int, int, const uint32_t *, uint8_t, uint8_t *, void *, int, void *, int);
