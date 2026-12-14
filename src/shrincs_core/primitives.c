#include "primitives.h"

#include <string.h>

static void shrincs_zero(void *buffer, size_t length) {
    volatile unsigned char *cursor = (volatile unsigned char *)buffer;
    size_t i;

    for (i = 0; i < length; i++) {
        cursor[i] = 0;
    }
}

static int shrincs_address_type_is_known(uint8_t address_type) {
    return address_type <= 6 || (address_type >= 16 && address_type <= 18) ||
           address_type == 21 || address_type == 22;
}

static void shrincs_store_u32_be(uint8_t output[4], uint32_t value) {
    output[0] = (uint8_t)(value >> 24);
    output[1] = (uint8_t)(value >> 16);
    output[2] = (uint8_t)(value >> 8);
    output[3] = (uint8_t)value;
}

int shrincs_address_pack(
    uint8_t output[22],
    uint8_t height,
    uint64_t index,
    uint8_t address_type,
    uint32_t word1,
    uint32_t word2,
    uint32_t word3
) {
    size_t i;

    if (output == NULL || !shrincs_address_type_is_known(address_type)) {
        return -1;
    }

    output[0] = height;
    for (i = 0; i < 8; i++) {
        output[1 + i] = (uint8_t)(index >> (56 - (8 * i)));
    }
    output[9] = address_type;
    shrincs_store_u32_be(output + 10, word1);
    shrincs_store_u32_be(output + 14, word2);
    shrincs_store_u32_be(output + 18, word3);
    return 0;
}

int shrincs_f(
    shrincs_sha256_fn sha256,
    void *context,
    const uint8_t pk_seed[16],
    const uint8_t address[22],
    const uint8_t message[16],
    uint8_t output[16]
) {
    uint8_t input[102];
    uint8_t digest[32];
    int status;

    if (sha256 == NULL || pk_seed == NULL || address == NULL || message == NULL ||
        output == NULL || !shrincs_address_type_is_known(address[9])) {
        return -1;
    }

    if (address[9] != 0 && address[9] != 3 && address[9] != 16) {
        return -1;
    }

    memcpy(input, pk_seed, 16);
    memset(input + 16, 0, 48);
    memcpy(input + 64, address, 22);
    memcpy(input + 86, message, 16);

    status = sha256(context, input, sizeof(input), digest);
    if (status != 0) {
        shrincs_zero(digest, sizeof(digest));
        shrincs_zero(input, sizeof(input));
        return -1;
    }

    memcpy(output, digest, 16);
    shrincs_zero(digest, sizeof(digest));
    shrincs_zero(input, sizeof(input));
    return 0;
}