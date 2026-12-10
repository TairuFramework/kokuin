#pragma once

#include <stdint.h>

#include "constants.h"

/**
 * Enumeration of request types for context tracking.
 */
typedef enum {
    REQ_NONE = 0,
    REQ_GET_PUBLIC_KEY,
    REQ_SIGN_MESSAGE,
    REQ_EXPORT_KA_SEED,
    REQ_SIGN_MESSAGE_REVIEW,
} request_type_e;

/**
 * Global application context.
 */
typedef struct {
    request_type_e req_type;

    // BIP32 derivation path
    uint32_t bip32_path[MAX_BIP32_PATH_LEN];
    uint8_t bip32_path_len;

    // Message accumulation buffer for SIGN_MESSAGE
    uint8_t message[MAX_MESSAGE_SIZE];
    uint16_t message_len;

    // SHA-256 digest of the message, shown to the user during the sign review
    uint8_t message_digest[32];

} global_ctx_t;
