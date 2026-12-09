#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dispatcher.h"
#include "globals.h"
#include "handlers.h"
#include "crypto.h"
#include "sign_message.h"
#include "sw.h"

global_ctx_t G_context;
uint8_t G_io_tx_buffer[260];
static uint32_t derived_path[MAX_BIP32_PATH_LEN];
static int derivations;
static int signatures;
static int status;
static uint8_t signed_message[MAX_MESSAGE_SIZE];
static size_t signed_length;
int io_send_sw(uint16_t sw) { status = sw; return sw; }
int io_send_response_pointer(const uint8_t *data, size_t size, uint16_t sw) {
    (void) data; (void) size; return io_send_sw(sw);
}
int handler_get_app_version(void) { return io_send_sw(SW_OK); }
void ui_display_sign(void) {}
void ui_display_export_ka_seed(void) {}
int bip32_derive_with_seed_init_privkey_256(int mode, int curve, const uint32_t *path,
    uint8_t length, cx_ecfp_private_key_t *key, void *chain, void *seed, int size) {
    (void) mode; (void) curve; (void) chain; (void) seed; (void) size;
    memcpy(derived_path, path, length * sizeof(uint32_t));
    memset(key, 0, sizeof(*key)); key->d_len = 32; derivations++; return CX_OK;
}
int bip32_derive_with_seed_get_pubkey_256(int mode, int curve, const uint32_t *path,
    uint8_t length, uint8_t *key, void *chain, int hash, void *seed, int size) {
    (void) mode; (void) curve; (void) path; (void) length; (void) chain;
    (void) hash; (void) seed; (void) size; memset(key, 0, 65); return CX_OK;
}
int cx_eddsa_sign_no_throw(const cx_ecfp_private_key_t *key, int hash,
    const uint8_t *message, size_t length, uint8_t *signature, size_t size) {
    (void) key; (void) hash;
    memcpy(signed_message, message, length); signed_length = length;
    memset(signature, 0, size); signatures++; return CX_OK;
}
int cx_hmac_sha256_init_no_throw(cx_hmac_sha256_t *ctx, const uint8_t *key, size_t size) {
    (void) ctx; (void) key; (void) size; return CX_OK;
}
int cx_hmac_no_throw(cx_hmac_t *ctx, int flags, const uint8_t *in, size_t length,
    uint8_t *out, size_t size) {
    (void) ctx; (void) flags; (void) in; (void) length; memset(out, 0, size); return CX_OK;
}
void cx_hash_sha256(const uint8_t *in, size_t length, uint8_t *out, size_t size) {
    (void) in; (void) length; memset(out, 0, size);
}
static uint8_t authority[] = {7, 128,0,0,44, 128,0,3,108, 128,0,0,0,
    128,0,0,2, 128,0,0,0, 128,0,0,3, 128,0,0,4, 1};
static uint8_t agreement[] = {7, 128,0,0,44, 128,0,3,108, 128,0,0,0,
    128,0,0,9, 128,0,0,1, 128,0,0,8, 128,0,0,7};
int main(int argc, char **argv) {
    if (argc != 2) { return 1; }
    command_t first = {.cla = CLA, .ins = INS_SIGN_MESSAGE, .p1 = P1_FIRST,
        .p2 = P2_MORE, .data = authority, .lc = sizeof(authority)};
    apdu_dispatcher(&first);
    global_ctx_t original = G_context;
    if (strcmp(argv[1], "approval") == 0) {
        memcpy(G_context.bip32_path, (uint32_t[]){0x8000002c, 0x8000036c,
            0x80000000, 0x80000009, 0x80000001, 0x80000008, 0x80000007}, 28);
        G_context.req_type = REQ_SIGN_MESSAGE_REVIEW;
        sign_approved();
        printf("%d %d\n", derivations, signatures);
        return 0;
    }
    if (strcmp(argv[1], "recovery") == 0) {
        uint8_t replacement[sizeof(authority)];
        memcpy(replacement, authority, sizeof(authority));
        replacement[28] = 6;
        replacement[29] = 9;
        first.data = replacement;
        int restarted = apdu_dispatcher(&first) == SW_OK;
        int replaced = G_context.message_len == 1 && G_context.message[0] == 9 &&
            G_context.bip32_path[6] == 0x80000006u;
        uint8_t last = 8;
        command_t continuation = {.cla = CLA, .ins = INS_SIGN_MESSAGE,
            .p1 = P1_CONTINUATION, .p2 = P2_LAST, .data = &last, .lc = 1};
        apdu_dispatcher(&continuation);
        sign_approved();
        uint32_t expected[MAX_BIP32_PATH_LEN];
        uint8_t expected_length = 0;
        parse_bip32_path(replacement, sizeof(replacement), expected, &expected_length);
        printf("%d %d %d %d %d\n", restarted, replaced, signatures,
            memcmp(derived_path, expected, expected_length * sizeof(uint32_t)) == 0,
            signed_length == 2 && signed_message[0] == 9 && signed_message[1] == 8);
        return 0;
    }
    buffer_t invalid = {.ptr = agreement, .size = sizeof(agreement)};
    if (strcmp(argv[1], "public") == 0) {
        handler_get_public_key(&invalid);
    } else if (strcmp(argv[1], "first") == 0) {
        handler_sign_message(&invalid, P1_FIRST, P2_MORE);
    } else if (strcmp(argv[1], "partial") == 0) {
        agreement[25] = 0;
        handler_get_public_key(&invalid);
    } else if (strcmp(argv[1], "p2") == 0) {
        handler_sign_message(&invalid, P1_CONTINUATION, 1);
    } else if (strcmp(argv[1], "overflow") == 0) {
        G_context.message_len = MAX_MESSAGE_SIZE;
        original = G_context;
        handler_sign_message(&invalid, P1_CONTINUATION, P2_MORE);
        int unchanged = memcmp(&original, &G_context, sizeof(G_context)) == 0;
        printf("%d %d\n", status, unchanged);
        return 0;
    } else if (strcmp(argv[1], "export") == 0) {
        invalid.ptr = authority; invalid.size = sizeof(authority) - 1;
        handler_export_ka_seed(&invalid);
    } else if (strcmp(argv[1], "restart-invalid") == 0 ||
               strcmp(argv[1], "restart-p2") == 0 ||
               strcmp(argv[1], "restart-truncated") == 0) {
        first.data = agreement;
        first.lc = sizeof(agreement);
        if (strcmp(argv[1], "restart-p2") == 0) {
            first.data = authority;
            first.p2 = 1;
        }
        if (strcmp(argv[1], "restart-truncated") == 0) { first.lc = 2; }
        apdu_dispatcher(&first);
    } else if (strcmp(argv[1], "cla") == 0 || strcmp(argv[1], "p1") == 0) {
        first.cla = strcmp(argv[1], "cla") == 0 ? 0 : CLA;
        first.p1 = strcmp(argv[1], "p1") == 0 ? 1 : P1_CONTINUATION;
        apdu_dispatcher(&first);
    } else {
        command_t other = {.cla = CLA, .ins = atoi(argv[1]), .data = agreement,
            .lc = sizeof(agreement)};
        apdu_dispatcher(&other);
    }
    int unchanged = memcmp(&original, &G_context, sizeof(G_context)) == 0;
    int interloper_status = status;
    uint8_t last = 2;
    command_t continuation = {.cla = CLA, .ins = INS_SIGN_MESSAGE,
        .p1 = P1_CONTINUATION, .p2 = P2_LAST, .data = &last, .lc = 1};
    apdu_dispatcher(&continuation);
    sign_approved();
    printf("%d %d %d %d %d\n", interloper_status, unchanged, signatures,
        memcmp(derived_path, original.bip32_path,
            original.bip32_path_len * sizeof(uint32_t)) == 0 &&
            signed_length == 2 && signed_message[0] == 1 && signed_message[1] == 2, status);
    return 0;
}
