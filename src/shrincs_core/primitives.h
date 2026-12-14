#ifndef SHRINCS_PRIMITIVES_H
#define SHRINCS_PRIMITIVES_H

#include <stddef.h>
#include <stdint.h>

/*
 * POC-ONLY FXMSS PROFILE FOR KENDRYTE K210 (NOT PRODUCTION-READY):
 * This POC fixes a balanced FXMSS tree (BXMSS) at depth 8 (256 stateful leaves,
 * constant 660-byte stateful signature, 5,777-byte stateless fallback after
 * exhaustion) so the tree fits comfortably within the K210's 6 MiB general SRAM.
 * Larger trees such as BXMSS-20 (~32 MiB cached) do not fit on K210.
 * See docs/process.md for all POC trade-offs and non-production boundaries.
 */
#define SHRINCS_POC_FXMSS_SHAPE_BALANCED 1u
#define SHRINCS_POC_FXMSS_DEPTH 8u
#define SHRINCS_POC_FXMSS_MAX_LEAVES 256u
#define SHRINCS_POC_STATEFUL_SIG_BYTES 660u
#define SHRINCS_POC_STATELESS_SIG_BYTES 5777u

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
