#pragma once
#include <stdint.h>
#include <stddef.h>
typedef struct {
    uint8_t cla;
    uint8_t ins;
    uint8_t p1;
    uint8_t p2;
    uint8_t lc;
    const uint8_t *data;
} command_t;
int io_send_sw(uint16_t sw);
extern uint8_t G_io_tx_buffer[260];
int io_send_response_pointer(const uint8_t *, size_t, uint16_t);
