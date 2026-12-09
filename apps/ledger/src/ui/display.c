#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "os.h"
#include "glyphs.h"
#include "bip32.h"
#include "nbgl_use_case.h"

#include "display.h"
#include "globals.h"
#include "menu.h"
#include "sign_message.h"
#include "export_ka_seed.h"

static char g_account[64];
static char g_digest[2 * sizeof(G_context.message_digest) + 1];
static char g_profile[11];
static char g_generation[11];
static char g_sequence[11];

static nbgl_contentTagValue_t pairs[4];
static nbgl_contentTagValueList_t pairList;

static void format_hex(const uint8_t *in, size_t in_len, char *out) {
    static const char alphabet[] = "0123456789abcdef";
    for (size_t i = 0; i < in_len; i++) {
        out[2 * i] = alphabet[(in[i] >> 4) & 0x0f];
        out[2 * i + 1] = alphabet[in[i] & 0x0f];
    }
    out[2 * in_len] = '\0';
}

// Invoked once the review reaches a decision: sign on approval, discard on reject.
// Every branch answers the pending APDU before returning to the idle screen, and
// the status screen reports the outcome the host was given.
static void review_choice(bool confirm) {
    if (!confirm) {
        sign_rejected();
        nbgl_useCaseReviewStatus(STATUS_TYPE_MESSAGE_REJECTED, ui_menu_main);
    } else if (sign_approved()) {
        nbgl_useCaseReviewStatus(STATUS_TYPE_MESSAGE_SIGNED, ui_menu_main);
    } else {
        nbgl_useCaseStatus("Signing failed", false, ui_menu_main);
    }
}

void ui_display_sign(void) {
    if (!bip32_path_format(G_context.bip32_path, G_context.bip32_path_len,
                           g_account, sizeof(g_account))) {
        g_account[0] = '\0';
    }
    format_hex(G_context.message_digest, sizeof(G_context.message_digest), g_digest);

    pairs[0].item = "Account";
    pairs[0].value = g_account;
    pairs[1].item = "Digest";
    pairs[1].value = g_digest;

    pairList.nbMaxLinesForValue = 0;
    pairList.nbPairs = 2;
    pairList.pairs = pairs;
    pairList.wrapping = false;

    nbgl_useCaseReview(TYPE_MESSAGE,
                       &pairList,
                       &ICON_APP_KOKUIN,
                       "Review message",
                       NULL,
                       "Sign message",
                       review_choice);
}

static void agreement_choice(bool confirm) {
    if (!confirm) {
        export_ka_seed_rejected();
        nbgl_useCaseStatus("Seed export rejected", false, ui_menu_main);
    } else if (export_ka_seed_approved()) {
        nbgl_useCaseStatus("Seed exported", true, ui_menu_main);
    } else {
        nbgl_useCaseStatus("Seed export failed", false, ui_menu_main);
    }
}

void ui_display_export_ka_seed(void) {
    snprintf(g_profile, sizeof(g_profile), "%d",
             (int) (G_context.bip32_path[3] & 0x7fffffffu));
    snprintf(g_generation, sizeof(g_generation), "%d",
             (int) (G_context.bip32_path[5] & 0x7fffffffu));
    snprintf(g_sequence, sizeof(g_sequence), "%d",
             (int) (G_context.bip32_path[6] & 0x7fffffffu));

    pairs[0].item = "Profile";
    pairs[0].value = g_profile;
    pairs[1].item = "Generation";
    pairs[1].value = g_generation;
    pairs[2].item = "Sequence";
    pairs[2].value = g_sequence;
    pairs[3].item = "Warning";
    pairs[3].value = "Exports a decryption key to this computer. Anything encrypted to it can be read there.";

    pairList.nbMaxLinesForValue = 0;
    pairList.nbPairs = 4;
    pairList.pairs = pairs;
    pairList.wrapping = true;

    nbgl_useCaseReview(TYPE_OPERATION,
                       &pairList,
                       &ICON_APP_KOKUIN,
                       "Review key export",
                       NULL,
                       "Export seed",
                       agreement_choice);
}
