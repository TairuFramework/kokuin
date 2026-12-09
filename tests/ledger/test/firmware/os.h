#pragma once
#include <string.h>
#define BEGIN_TRY do
#define TRY if (1)
#define CATCH_OTHER(e) else for (int e = 0; e < 1; e++)
#define FINALLY if (1)
#define END_TRY while (0)
static inline void harness_bzero(void *ptr, size_t size) {
    volatile unsigned char *bytes = ptr;
    while (size-- > 0) { *bytes++ = 0; }
}
#define explicit_bzero harness_bzero
