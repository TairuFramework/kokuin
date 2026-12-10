#include <string.h>

#include "os.h"
#include "cx.h"
#include "io.h"

#include "handlers.h"
#include "constants.h"
#include "globals.h"
#include "crypto.h"
#include "sw.h"
#include "sign_message.h"
#include "display.h"

bool sign_approved(void) {
    if (G_context.req_type != REQ_SIGN_MESSAGE_REVIEW) {
        return false;
    }
    if (!is_signing_path(G_context.bip32_path, G_context.bip32_path_len)) {
        explicit_bzero(&G_context, sizeof(G_context));
        io_send_sw(SW_INVALID_DATA);
        return false;
    }
    G_context.req_type = REQ_NONE;

    cx_ecfp_private_key_t private_key;

    if (derive_ed25519_keys(G_context.bip32_path, G_context.bip32_path_len,
                            &private_key, NULL) != 0) {
        explicit_bzero(&private_key, sizeof(private_key));
        io_send_sw(SW_INTERNAL_ERROR);
        return false;
    }

    uint8_t signature[ED25519_SIG_LEN];
    cx_err_t error = cx_eddsa_sign_no_throw(&private_key,
                                             CX_SHA512,
                                             G_context.message,
                                             G_context.message_len,
                                             signature,
                                             ED25519_SIG_LEN);

    explicit_bzero(&private_key, sizeof(private_key));
    explicit_bzero(G_context.message, sizeof(G_context.message));
    G_context.message_len = 0;

    if (error != CX_OK) {
        io_send_sw(SW_INTERNAL_ERROR);
        return false;
    }

    io_send_response_pointer(signature, ED25519_SIG_LEN, SW_OK);
    return true;
}

void sign_rejected(void) {
    if (G_context.req_type != REQ_SIGN_MESSAGE_REVIEW) {
        return;
    }
    G_context.req_type = REQ_NONE;
    explicit_bzero(G_context.message, sizeof(G_context.message));
    G_context.message_len = 0;
    io_send_sw(SW_USER_REJECTED);
}

int handler_sign_message(buffer_t *cdata, uint8_t p1, uint8_t p2) {
    if (p2 != P2_MORE && p2 != P2_LAST) {
        return io_send_sw(SW_INVALID_DATA);
    }
    if (p1 == P1_FIRST) {
        uint32_t path[MAX_BIP32_PATH_LEN];
        uint8_t path_len = 0;
        int consumed = parse_bip32_path(cdata->ptr, cdata->size, path, &path_len);
        if (consumed < 0 || !is_signing_path(path, path_len)) {
            return io_send_sw(SW_INVALID_DATA);
        }

        uint16_t msg_len = cdata->size - consumed;
        if (msg_len > MAX_MESSAGE_SIZE) {
            return io_send_sw(SW_INVALID_DATA);
        }

        explicit_bzero(&G_context, sizeof(G_context));
        memcpy(G_context.bip32_path, path, path_len * sizeof(uint32_t));
        G_context.bip32_path_len = path_len;
        G_context.req_type = REQ_SIGN_MESSAGE;
        if (msg_len > 0) {
            memmove(G_context.message, cdata->ptr + consumed, msg_len);
        }
        G_context.message_len = msg_len;
    } else if (p1 == P1_CONTINUATION) {
        if (G_context.req_type != REQ_SIGN_MESSAGE ||
            G_context.message_len + cdata->size > MAX_MESSAGE_SIZE) {
            return io_send_sw(SW_INVALID_DATA);
        }

        memmove(G_context.message + G_context.message_len, cdata->ptr, cdata->size);
        G_context.message_len += cdata->size;
    } else {
        return io_send_sw(SW_INVALID_DATA);
    }

    if (p2 == P2_MORE) {
        return io_send_sw(SW_OK);
    }

    digest_sha256(G_context.message, G_context.message_len,
                  G_context.message_digest);
    G_context.req_type = REQ_SIGN_MESSAGE_REVIEW;
    ui_display_sign();
    return 0;
}
