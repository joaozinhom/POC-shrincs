#ifndef SHRINCS_PRIMITIVES_H
#define SHRINCS_PRIMITIVES_H

#include <stddef.h>
#include <stdint.h>

typedef int (*shrincs_sha256_fn)(
    void *context,
    const uint8_t *input,
    size_t input_len,
    uint8_t output[32]
);

int shrincs_address_pack(
    uint8_t output[22],
    uint8_t height,
    uint64_t index,
    uint8_t address_type,
    uint32_t word1,
    uint32_t word2,
    uint32_t word3
);

int shrincs_f(
    shrincs_sha256_fn sha256,
    void *context,
    const uint8_t pk_seed[16],
    const uint8_t address[22],
    const uint8_t message[16],
    uint8_t output[16]
);

#endif