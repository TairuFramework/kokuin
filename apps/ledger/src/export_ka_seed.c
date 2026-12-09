#include <string.h>

#include "os.h"
#include "cx.h"
#include "io.h"

#include "handlers.h"
#include "constants.h"
#include "globals.h"
#include "crypto.h"
#include "sw.h"
#include "export_ka_seed.h"
#include "display.h"

static bool is_agreement_path(const uint32_t *path, uint8_t path_len) {
    if (path_len != 7 ||
        path[0] != (0x80000000u | 44u) ||
        path[1] != (0x80000000u | 876u) ||
        path[2] != 0x80000000u ||
        path[4] != (0x80000000u | 1u)) {
        return false;
    }
    for (uint8_t i = 0; i < path_len; i++) {
        if ((path[i] & 0x80000000u) == 0) {
            return false;
        }
    }
    return true;
}

bool export_ka_seed_approved(void) {
    if (G_context.req_type != REQ_EXPORT_KA_SEED) {
        return false;
    }

    struct {
        cx_ecfp_private_key_t node;
        cx_hmac_sha256_t hmac;
        uint8_t salt[32];
        uint8_t prk[32];
        uint8_t seed[KA_SEED_LEN];
    } secrets = {0};
    static const uint8_t expand_input[] = "did:kokuin/v1|X-Wing\x01";
    volatile bool success = false;

    BEGIN_TRY {
        TRY {
            do {
                G_context.req_type = REQ_NONE;
                if (!is_agreement_path(G_context.bip32_path, G_context.bip32_path_len)) {
                    break;
                }
                if (derive_ed25519_keys(G_context.bip32_path, G_context.bip32_path_len,
                                        &secrets.node, NULL) != 0) {
                    break;
                }
                if (cx_hmac_sha256_init_no_throw(&secrets.hmac, secrets.salt,
                                                 sizeof(secrets.salt)) != CX_OK ||
                    cx_hmac_no_throw((cx_hmac_t *) &secrets.hmac, CX_LAST | CX_NO_REINIT,
                                     secrets.node.d, secrets.node.d_len,
                                     secrets.prk, sizeof(secrets.prk)) != CX_OK) {
                    break;
                }
                explicit_bzero(&secrets.hmac, sizeof(secrets.hmac));
                if (cx_hmac_sha256_init_no_throw(&secrets.hmac, secrets.prk,
                                                 sizeof(secrets.prk)) != CX_OK ||
                    cx_hmac_no_throw((cx_hmac_t *) &secrets.hmac, CX_LAST | CX_NO_REINIT,
                                     expand_input, sizeof(expand_input) - 1,
                                     secrets.seed, sizeof(secrets.seed)) != CX_OK) {
                    break;
                }
                success = io_send_response_pointer(secrets.seed, sizeof(secrets.seed), SW_OK) >= 0;
            } while (0);
        }
        CATCH_OTHER(e) {
            (void) e;
        }
        FINALLY {
            explicit_bzero(&secrets, sizeof(secrets));
            explicit_bzero(G_io_tx_buffer, sizeof(G_io_tx_buffer));
            explicit_bzero(&G_context, sizeof(G_context));
        }
    } END_TRY;

    if (!success) {
        io_send_sw(SW_INTERNAL_ERROR);
    }
    return success;
}

void export_ka_seed_rejected(void) {
    if (G_context.req_type != REQ_EXPORT_KA_SEED) {
        return;
    }
    explicit_bzero(&G_context, sizeof(G_context));
    io_send_sw(SW_USER_REJECTED);
}

int handler_export_ka_seed(buffer_t *cdata) {
    uint32_t path[MAX_BIP32_PATH_LEN];
    uint8_t path_len = 0;
    int consumed = parse_bip32_path(cdata->ptr, cdata->size, path, &path_len);
    if (consumed < 0 || (size_t) consumed != cdata->size ||
        !is_agreement_path(path, path_len)) {
        return io_send_sw(SW_INVALID_DATA);
    }

    explicit_bzero(&G_context, sizeof(G_context));
    memcpy(G_context.bip32_path, path, path_len * sizeof(uint32_t));
    G_context.bip32_path_len = path_len;
    G_context.req_type = REQ_EXPORT_KA_SEED;
    ui_display_export_ka_seed();
    return 0;
}
