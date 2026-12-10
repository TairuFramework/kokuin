#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dispatcher.h"
#include "globals.h"
#include "handlers.h"

global_ctx_t G_context;
int io_send_sw(uint16_t sw) { return sw; }
int handler_get_app_version(void) { return -1; }
int handler_get_public_key(buffer_t *data) { (void) data; return -2; }
int handler_sign_message(buffer_t *data, uint8_t p1, uint8_t p2) {
    (void) data; (void) p1; (void) p2; return -3;
}
int handler_export_ka_seed(buffer_t *data) { (void) data; return -5; }
int main(int argc, char **argv) {
    if (argc != 3) { return 1; }
    memset(&G_context, 0x42, sizeof(G_context));
    G_context.req_type = argv[2][0] == 's' ? REQ_SIGN_MESSAGE_REVIEW : REQ_EXPORT_KA_SEED;
    global_ctx_t original = G_context;
    uint8_t data = 1;
    command_t command = {.cla = CLA, .ins = atoi(argv[1]), .data = &data, .lc = 1};
    int status = apdu_dispatcher(&command);
    printf("%d %d\n", status, memcmp(&original, &G_context, sizeof(G_context)) == 0);
    return 0;
}
