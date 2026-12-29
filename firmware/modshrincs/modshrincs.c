/*
 * Native MicroPython C module `shrincs` for Krux SHRINCS-only K210 firmware.
 *
 * Compiles the audited freestanding src/shrincs_core/*.c directly into MaixPy
 * and binds its SHA-256 backend to the Kendryte K210 hardware SHA-256 peripheral
 * (falling back to software SHA-256 only when a message exceeds the 16-bit K210
 * hardware block counter limit of 4,194,231 bytes).
 *
 * Watchdog safety: feeds WDT_DEVICE_0 periodically inside the hash backend and
 * on every progress callback so long-running keygen / stateless SLH-DSA signing
 * never trips Krux's 30-second hardware watchdog.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "py/mperrno.h"
#include "py/nlr.h"
#include "py/obj.h"
#include "py/objstr.h"
#include "py/runtime.h"

#include "sha256.h"
#include "wdt.h"

#include "p521.h"
#include "primitives.h"
#include "sha256_sw.h"
#include "shrincs.h"

/*
 * K210 sha_num_reg.sha_data_cnt is 16-bit:
 *   blocks = (input_len + 64 + 8) / 64 <= 65535
 *   => input_len <= 65535 * 64 - 9 = 4,194,231 bytes.
 */
#define K210_SHA256_MAX_HW_BYTES 4194231u

/*
 * Static .bss buffers avoid MicroPython stack overflow and heap fragmentation
 * on K210. g_bxmss8_cache holds ONLY public Merkle tree nodes (authenticated
 * against sf_root before use); g_sig_buf is wiped immediately after copying.
 */
static shrincs_bxmss8_cache_t g_bxmss8_cache;
static shrincs_sl_top_cache_t g_sl_top_cache;
static uint8_t g_sig_buf[SHRINCS_SL_SIG_BYTES];
static uint32_t g_wdt_hash_ticks = 0u;

static inline void maybe_feed_wdt(void) {
    if ((++g_wdt_hash_ticks & 0xFFu) == 0u) {
        wdt_feed(WDT_DEVICE_0);
    }
}

static int k210_hw_sha256_one_shot(
    void *user_ctx,
    const uint8_t *data,
    size_t len,
    uint8_t out[32]
) {
    sha256_context_t ctx;
    uint32_t aligned_out[8];

    (void)user_ctx;
    if (out == NULL || (data == NULL && len > 0u)) {
        return -1;
    }
    maybe_feed_wdt();
    if (len > K210_SHA256_MAX_HW_BYTES) {
        return shrincs_sha256_sw_one_shot(NULL, data, len, out);
    }

    sha256_init(&ctx, len);
    if (len > 0u) {
        sha256_update(&ctx, data, len);
    }
    sha256_final(&ctx, (uint8_t *)aligned_out);
    memcpy(out, aligned_out, 32u);
    shrincs_memzero(&ctx, sizeof(ctx));
    shrincs_memzero(aligned_out, sizeof(aligned_out));
    return 0;
}

static int k210_hw_sha256_chunks(
    void *user_ctx,
    const shrincs_chunk_t *chunks,
    size_t num_chunks,
    uint8_t out[32]
) {
    sha256_context_t ctx;
    uint32_t aligned_out[8];
    size_t total_len = 0u;
    size_t i;

    (void)user_ctx;
    if (out == NULL || (chunks == NULL && num_chunks > 0u)) {
        return -1;
    }
    for (i = 0u; i < num_chunks; i++) {
        if (chunks[i].data == NULL && chunks[i].len > 0u) {
            return -1;
        }
        if (chunks[i].len > SIZE_MAX - total_len) {
            return -1;
        }
        total_len += chunks[i].len;
    }

    maybe_feed_wdt();
    if (total_len > K210_SHA256_MAX_HW_BYTES) {
        return shrincs_sha256_sw_chunks(NULL, chunks, num_chunks, out);
    }

    sha256_init(&ctx, total_len);
    for (i = 0u; i < num_chunks; i++) {
        if (chunks[i].len > 0u) {
            sha256_update(&ctx, chunks[i].data, chunks[i].len);
        }
    }
    sha256_final(&ctx, (uint8_t *)aligned_out);
    memcpy(out, aligned_out, 32u);
    shrincs_memzero(&ctx, sizeof(ctx));
    shrincs_memzero(aligned_out, sizeof(aligned_out));
    return 0;
}

static const shrincs_hash_backend_t K210_HW_BACKEND = {
    .user_ctx = NULL,
    .hash_one_shot = k210_hw_sha256_one_shot,
    .hash_chunks = k210_hw_sha256_chunks,
};

static void shrincs_progress_trampoline(
    void *user_ctx,
    const char *stage,
    uint32_t done,
    uint32_t total
) {
    mp_obj_t cb = (mp_obj_t)user_ctx;
    wdt_feed(WDT_DEVICE_0);
    if (cb == NULL || cb == mp_const_none) {
        return;
    }

    /*
     * Catch Python callback exceptions so shrincs_core always finishes
     * zeroing stack secrets and restoring internal state cleanly.
     */
    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        mp_obj_t args[3];
        const char *label = (stage != NULL) ? stage : "";
        args[0] = mp_obj_new_str(label, strlen(label));
        args[1] = mp_obj_new_int_from_uint(done);
        args[2] = mp_obj_new_int_from_uint(total);
        mp_call_function_n_kw(cb, 3, 0, args);
        nlr_pop();
    }
}

STATIC void raise_shrincs_error(const char *op, int rc) {
    nlr_raise(mp_obj_new_exception_msg_varg(&mp_type_ValueError, "%s failed (rc=%d)", op, rc));
}

/* shrincs.hkdf_sha256(ikm, salt=b"", info=b"", out_len=48) -> bytes */
STATIC mp_obj_t mod_shrincs_hkdf_sha256(
    size_t n_args,
    const mp_obj_t *pos_args,
    mp_map_t *kw_args
) {
    enum { ARG_ikm, ARG_salt, ARG_info, ARG_out_len };
    static const mp_arg_t allowed_args[] = {
        { MP_QSTR_ikm, MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_salt, MP_ARG_OBJ, { .u_obj = mp_const_none } },
        { MP_QSTR_info, MP_ARG_OBJ, { .u_obj = mp_const_none } },
        { MP_QSTR_out_len, MP_ARG_INT, { .u_int = SHRINCS_SEED_BYTES } },
    };
    mp_arg_val_t args[MP_ARRAY_SIZE(allowed_args)];
    mp_arg_parse_all(
        n_args, pos_args, kw_args, MP_ARRAY_SIZE(allowed_args), allowed_args, args
    );

    mp_buffer_info_t ikm_buf;
    mp_buffer_info_t salt_buf = { .buf = NULL, .len = 0 };
    mp_buffer_info_t info_buf = { .buf = NULL, .len = 0 };
    mp_get_buffer_raise(args[ARG_ikm].u_obj, &ikm_buf, MP_BUFFER_READ);
    if (args[ARG_salt].u_obj != mp_const_none) {
        mp_get_buffer_raise(args[ARG_salt].u_obj, &salt_buf, MP_BUFFER_READ);
    }
    if (args[ARG_info].u_obj != mp_const_none) {
        mp_get_buffer_raise(args[ARG_info].u_obj, &info_buf, MP_BUFFER_READ);
    }

    mp_int_t out_len_i = args[ARG_out_len].u_int;
    if (out_len_i <= 0 || out_len_i > 255 * 32) {
        mp_raise_ValueError("invalid HKDF out_len");
    }
    size_t out_len = (size_t)out_len_i;
    uint8_t *out_buf = m_new(uint8_t, out_len);
    int rc = shrincs_hkdf_sha256(
        &K210_HW_BACKEND,
        (const uint8_t *)salt_buf.buf,
        salt_buf.len,
        (const uint8_t *)ikm_buf.buf,
        ikm_buf.len,
        (const uint8_t *)info_buf.buf,
        info_buf.len,
        out_buf,
        out_len
    );
    if (rc != SHRINCS_OK) {
        shrincs_memzero(out_buf, out_len);
        m_del(uint8_t, out_buf, out_len);
        raise_shrincs_error("hkdf_sha256", rc);
    }

    mp_obj_t res = mp_obj_new_bytes(out_buf, out_len);
    shrincs_memzero(out_buf, out_len);
    m_del(uint8_t, out_buf, out_len);
    return res;
}
STATIC MP_DEFINE_CONST_FUN_OBJ_KW(mod_shrincs_hkdf_sha256_obj, 1, mod_shrincs_hkdf_sha256);

/*
 * shrincs.keygen(seed, tree_shape=1, tree_depth=8, pure_shrincs=False, progress_cb=None, prune_top1=False)
 * -> (seckey_82B, pubkey_48B, p521_priv_66B_or_empty, p521_pub_133B_or_empty, cache_ready)
 */
STATIC mp_obj_t mod_shrincs_keygen(
    size_t n_args,
    const mp_obj_t *pos_args,
    mp_map_t *kw_args
) {
    enum {
        ARG_seed,
        ARG_tree_shape,
        ARG_tree_depth,
        ARG_pure_shrincs,
        ARG_progress_cb,
        ARG_prune_top1,
    };
    static const mp_arg_t allowed_args[] = {
        { MP_QSTR_seed, MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_tree_shape, MP_ARG_INT, { .u_int = SHRINCS_POC_FXMSS_SHAPE_BALANCED } },
        { MP_QSTR_tree_depth, MP_ARG_INT, { .u_int = SHRINCS_POC_FXMSS_DEPTH } },
        { MP_QSTR_pure_shrincs, MP_ARG_BOOL, { .u_bool = false } },
        { MP_QSTR_progress_cb, MP_ARG_OBJ, { .u_obj = mp_const_none } },
        { MP_QSTR_prune_top1, MP_ARG_BOOL, { .u_bool = false } },
    };
    mp_arg_val_t args[MP_ARRAY_SIZE(allowed_args)];
    mp_arg_parse_all(
        n_args, pos_args, kw_args, MP_ARRAY_SIZE(allowed_args), allowed_args, args
    );

    mp_buffer_info_t seed_buf;
    mp_get_buffer_raise(args[ARG_seed].u_obj, &seed_buf, MP_BUFFER_READ);
    if (seed_buf.len != SHRINCS_SEED_BYTES) {
        mp_raise_ValueError("seed must be 48 bytes");
    }

    mp_int_t shape_i = args[ARG_tree_shape].u_int;
    mp_int_t depth_i = args[ARG_tree_depth].u_int;
    if (shape_i < 0 || shape_i > 255 || depth_i < 0 || depth_i > 255) {
        mp_raise_ValueError("invalid tree_shape or tree_depth");
    }
    uint8_t shape = (uint8_t)shape_i;
    uint8_t depth = (uint8_t)depth_i;
    bool pure = args[ARG_pure_shrincs].u_bool;
    bool prune_top1 = args[ARG_prune_top1].u_bool;
    mp_obj_t cb = args[ARG_progress_cb].u_obj;
    if (cb != mp_const_none && !mp_obj_is_callable(cb)) {
        mp_raise_TypeError("progress_cb must be callable or None");
    }

    uint8_t seckey_out[SHRINCS_SECKEY_BYTES];
    uint8_t pubkey_out[SHRINCS_PUBKEY_BYTES];
    uint8_t p521_priv[P521_SCALAR_BYTES];
    uint8_t p521_pub[P521_PUBKEY_UNCOMPRESSED_BYTES];
    int use_cache = (shape == SHRINCS_FXMSS_SHAPE_BALANCED && depth == 8u);

    shrincs_memzero(&g_bxmss8_cache, sizeof(g_bxmss8_cache));
    shrincs_memzero(&g_sl_top_cache, sizeof(g_sl_top_cache));
    shrincs_memzero(seckey_out, sizeof(seckey_out));
    shrincs_memzero(pubkey_out, sizeof(pubkey_out));
    shrincs_memzero(p521_priv, sizeof(p521_priv));
    shrincs_memzero(p521_pub, sizeof(p521_pub));

    shrincs_set_progress_callback(shrincs_progress_trampoline, (void *)cb);
    wdt_feed(WDT_DEVICE_0);
    int rc;
    if (prune_top1) {
        rc = shrincs_keygen_exp_pruned_top1(
            &K210_HW_BACKEND,
            (const uint8_t *)seed_buf.buf,
            shape,
            depth,
            seckey_out,
            pubkey_out,
            use_cache ? &g_bxmss8_cache : NULL
        );
    } else {
        rc = shrincs_keygen(
            &K210_HW_BACKEND,
            (const uint8_t *)seed_buf.buf,
            shape,
            depth,
            seckey_out,
            pubkey_out,
            use_cache ? &g_bxmss8_cache : NULL,
            &g_sl_top_cache
        );
    }
    if (rc == SHRINCS_OK && !pure) {
        shrincs_progress_trampoline((void *)cb, "P521_KEYGEN", 0u, 1u);
        rc = p521_keygen_from_seed((const uint8_t *)seed_buf.buf, p521_priv, p521_pub);
        shrincs_progress_trampoline((void *)cb, "P521_KEYGEN", 1u, 1u);
    }
    shrincs_set_progress_callback(NULL, NULL);
    wdt_feed(WDT_DEVICE_0);

    if (rc != SHRINCS_OK) {
        shrincs_memzero(seckey_out, sizeof(seckey_out));
        shrincs_memzero(p521_priv, sizeof(p521_priv));
        shrincs_memzero(&g_bxmss8_cache, sizeof(g_bxmss8_cache));
        shrincs_memzero(&g_sl_top_cache, sizeof(g_sl_top_cache));
        raise_shrincs_error("keygen", rc);
    }

    mp_obj_t tuple_items[5];
    tuple_items[0] = mp_obj_new_bytes(seckey_out, sizeof(seckey_out));
    shrincs_memzero(seckey_out, sizeof(seckey_out));
    tuple_items[1] = mp_obj_new_bytes(pubkey_out, sizeof(pubkey_out));
    if (pure) {
        tuple_items[2] = mp_const_empty_bytes;
        tuple_items[3] = mp_const_empty_bytes;
    } else {
        tuple_items[2] = mp_obj_new_bytes(p521_priv, sizeof(p521_priv));
        shrincs_memzero(p521_priv, sizeof(p521_priv));
        tuple_items[3] = mp_obj_new_bytes(p521_pub, sizeof(p521_pub));
    }
    shrincs_memzero(p521_priv, sizeof(p521_priv));
    tuple_items[4] = mp_obj_new_bool(
        (use_cache ? (g_bxmss8_cache.valid != 0u) : true) &&
        (prune_top1 || (g_sl_top_cache.valid != 0u))
    );
    return mp_obj_new_tuple(5, tuple_items);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_KW(mod_shrincs_keygen_obj, 1, mod_shrincs_keygen);

/* shrincs.is_pruned_top1(seckey) -> bool */
STATIC mp_obj_t mod_shrincs_is_pruned_top1(mp_obj_t seckey_obj) {
    mp_buffer_info_t sk_buf;
    mp_get_buffer_raise(seckey_obj, &sk_buf, MP_BUFFER_READ);
    if (sk_buf.len != SHRINCS_SECKEY_BYTES) {
        mp_raise_ValueError("seckey must be 82 bytes");
    }
    wdt_feed(WDT_DEVICE_0);
    int rc = shrincs_is_exp_pruned_top1(&K210_HW_BACKEND, (const uint8_t *)sk_buf.buf);
    wdt_feed(WDT_DEVICE_0);
    if (rc < 0) {
        raise_shrincs_error("is_pruned_top1", rc);
    }
    return mp_obj_new_bool(rc == 1);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_1(mod_shrincs_is_pruned_top1_obj, mod_shrincs_is_pruned_top1);

/* shrincs.build_sl_cache(seckey, progress_cb=None) -> bool */
STATIC mp_obj_t mod_shrincs_build_sl_cache(
    size_t n_args,
    const mp_obj_t *pos_args,
    mp_map_t *kw_args
) {
    enum { ARG_seckey, ARG_progress_cb };
    static const mp_arg_t allowed_args[] = {
        { MP_QSTR_seckey, MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_progress_cb, MP_ARG_OBJ, { .u_obj = mp_const_none } },
    };
    mp_arg_val_t args[MP_ARRAY_SIZE(allowed_args)];
    mp_arg_parse_all(
        n_args, pos_args, kw_args, MP_ARRAY_SIZE(allowed_args), allowed_args, args
    );

    mp_buffer_info_t sk_buf;
    mp_get_buffer_raise(args[ARG_seckey].u_obj, &sk_buf, MP_BUFFER_READ);
    if (sk_buf.len != SHRINCS_SECKEY_BYTES) {
        mp_raise_ValueError("seckey must be 82 bytes");
    }
    mp_obj_t cb = args[ARG_progress_cb].u_obj;
    if (cb != mp_const_none && !mp_obj_is_callable(cb)) {
        mp_raise_TypeError("progress_cb must be callable or None");
    }

    shrincs_memzero(&g_bxmss8_cache, sizeof(g_bxmss8_cache));
    shrincs_memzero(&g_sl_top_cache, sizeof(g_sl_top_cache));
    shrincs_set_progress_callback(shrincs_progress_trampoline, (void *)cb);
    wdt_feed(WDT_DEVICE_0);
    int rc = shrincs_build_sl_top_cache(
        &K210_HW_BACKEND, (const uint8_t *)sk_buf.buf, &g_sl_top_cache
    );
    shrincs_set_progress_callback(NULL, NULL);
    wdt_feed(WDT_DEVICE_0);
    if (rc != SHRINCS_OK) {
        shrincs_memzero(&g_sl_top_cache, sizeof(g_sl_top_cache));
        raise_shrincs_error("build_sl_cache", rc);
    }
    return mp_obj_new_bool(g_sl_top_cache.valid != 0u);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_KW(mod_shrincs_build_sl_cache_obj, 1, mod_shrincs_build_sl_cache);

/* shrincs.pubkey_from_seckey(seckey) -> bytes(48) */
STATIC mp_obj_t mod_shrincs_pubkey_from_seckey(mp_obj_t seckey_obj) {
    mp_buffer_info_t sk_buf;
    mp_get_buffer_raise(seckey_obj, &sk_buf, MP_BUFFER_READ);
    if (sk_buf.len != SHRINCS_SECKEY_BYTES) {
        mp_raise_ValueError("seckey must be 82 bytes");
    }
    uint8_t pk[SHRINCS_PUBKEY_BYTES];
    int rc = shrincs_pubkey_from_seckey((const uint8_t *)sk_buf.buf, pk);
    if (rc != SHRINCS_OK) {
        raise_shrincs_error("pubkey_from_seckey", rc);
    }
    return mp_obj_new_bytes(pk, sizeof(pk));
}
STATIC MP_DEFINE_CONST_FUN_OBJ_1(mod_shrincs_pubkey_from_seckey_obj, mod_shrincs_pubkey_from_seckey);

/* shrincs.p521_pubkey_from_priv(priv) -> bytes(133) */
STATIC mp_obj_t mod_shrincs_p521_pubkey_from_priv(mp_obj_t priv_obj) {
    mp_buffer_info_t priv_buf;
    mp_get_buffer_raise(priv_obj, &priv_buf, MP_BUFFER_READ);
    if (priv_buf.len != P521_SCALAR_BYTES) {
        mp_raise_ValueError("p521 priv must be 66 bytes");
    }
    uint8_t pub[P521_PUBKEY_UNCOMPRESSED_BYTES];
    wdt_feed(WDT_DEVICE_0);
    int rc = p521_pubkey_from_priv((const uint8_t *)priv_buf.buf, pub);
    wdt_feed(WDT_DEVICE_0);
    if (rc != 0) {
        raise_shrincs_error("p521_pubkey_from_priv", rc);
    }
    return mp_obj_new_bytes(pub, sizeof(pub));
}
STATIC MP_DEFINE_CONST_FUN_OBJ_1(mod_shrincs_p521_pubkey_from_priv_obj, mod_shrincs_p521_pubkey_from_priv);

/*
 * shrincs.sign(seckey, message, ctx=b"", use_stateful=False, state_ctr=0, opt_rand=None, progress_cb=None, prune_top1=False)
 * -> bytes (660B stateful BXMSS-8 or 5777B stateless SLH-DSA)
 */
STATIC mp_obj_t mod_shrincs_sign(
    size_t n_args,
    const mp_obj_t *pos_args,
    mp_map_t *kw_args
) {
    enum {
        ARG_seckey,
        ARG_message,
        ARG_ctx,
        ARG_use_stateful,
        ARG_state_ctr,
        ARG_opt_rand,
        ARG_progress_cb,
        ARG_prune_top1,
    };
    static const mp_arg_t allowed_args[] = {
        { MP_QSTR_seckey, MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_message, MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_ctx, MP_ARG_OBJ, { .u_obj = mp_const_none } },
        { MP_QSTR_use_stateful, MP_ARG_BOOL, { .u_bool = false } },
        { MP_QSTR_state_ctr, MP_ARG_INT, { .u_int = 0 } },
        { MP_QSTR_opt_rand, MP_ARG_OBJ, { .u_obj = mp_const_none } },
        { MP_QSTR_progress_cb, MP_ARG_OBJ, { .u_obj = mp_const_none } },
        { MP_QSTR_prune_top1, MP_ARG_BOOL, { .u_bool = false } },
    };
    mp_arg_val_t args[MP_ARRAY_SIZE(allowed_args)];
    mp_arg_parse_all(
        n_args, pos_args, kw_args, MP_ARRAY_SIZE(allowed_args), allowed_args, args
    );

    mp_buffer_info_t sk_buf;
    mp_buffer_info_t msg_buf;
    mp_buffer_info_t ctx_buf = { .buf = NULL, .len = 0 };
    mp_buffer_info_t rand_buf = { .buf = NULL, .len = 0 };
    mp_get_buffer_raise(args[ARG_seckey].u_obj, &sk_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(args[ARG_message].u_obj, &msg_buf, MP_BUFFER_READ);
    if (sk_buf.len != SHRINCS_SECKEY_BYTES) {
        mp_raise_ValueError("seckey must be 82 bytes");
    }
    if (args[ARG_ctx].u_obj != mp_const_none) {
        mp_get_buffer_raise(args[ARG_ctx].u_obj, &ctx_buf, MP_BUFFER_READ);
    }
    if (ctx_buf.len > SHRINCS_MAX_CTX_BYTES) {
        mp_raise_ValueError("ctx exceeds 255 bytes");
    }

    const uint8_t *opt_rand_ptr = NULL;
    if (args[ARG_opt_rand].u_obj != mp_const_none) {
        mp_get_buffer_raise(args[ARG_opt_rand].u_obj, &rand_buf, MP_BUFFER_READ);
        if (rand_buf.len != 16u) {
            mp_raise_ValueError("opt_rand must be 16 bytes");
        }
        opt_rand_ptr = (const uint8_t *)rand_buf.buf;
    }

    mp_int_t ctr_i = args[ARG_state_ctr].u_int;
    if (ctr_i < 0) {
        mp_raise_ValueError("state_ctr must be non-negative");
    }
    bool prune_top1 = args[ARG_prune_top1].u_bool;
    mp_obj_t cb = args[ARG_progress_cb].u_obj;
    if (cb != mp_const_none && !mp_obj_is_callable(cb)) {
        mp_raise_TypeError("progress_cb must be callable or None");
    }

    const shrincs_bxmss8_cache_t *cache_arg = NULL;
    if (g_bxmss8_cache.valid != 0u) {
        cache_arg = &g_bxmss8_cache;
    }
    const shrincs_sl_top_cache_t *sl_cache_arg = NULL;
    if (g_sl_top_cache.valid != 0u) {
        sl_cache_arg = &g_sl_top_cache;
    }

    size_t sig_len = 0u;
    uint32_t grind_trials = 0u;
    shrincs_memzero(g_sig_buf, sizeof(g_sig_buf));
    shrincs_set_progress_callback(shrincs_progress_trampoline, (void *)cb);
    wdt_feed(WDT_DEVICE_0);
    int rc;
    if (prune_top1) {
        rc = shrincs_sign_exp_pruned_top1(
            &K210_HW_BACKEND,
            (const uint8_t *)msg_buf.buf,
            msg_buf.len,
            (const uint8_t *)ctx_buf.buf,
            ctx_buf.len,
            (const uint8_t *)sk_buf.buf,
            args[ARG_use_stateful].u_bool ? 1 : 0,
            (uint64_t)ctr_i,
            opt_rand_ptr,
            cache_arg,
            g_sig_buf,
            sizeof(g_sig_buf),
            &sig_len,
            &grind_trials
        );
    } else {
        rc = shrincs_sign(
            &K210_HW_BACKEND,
            (const uint8_t *)msg_buf.buf,
            msg_buf.len,
            (const uint8_t *)ctx_buf.buf,
            ctx_buf.len,
            (const uint8_t *)sk_buf.buf,
            args[ARG_use_stateful].u_bool ? 1 : 0,
            (uint64_t)ctr_i,
            opt_rand_ptr,
            cache_arg,
            sl_cache_arg,
            g_sig_buf,
            sizeof(g_sig_buf),
            &sig_len
        );
    }
    shrincs_set_progress_callback(NULL, NULL);
    wdt_feed(WDT_DEVICE_0);

    if (rc != SHRINCS_OK) {
        shrincs_memzero(g_sig_buf, sizeof(g_sig_buf));
        raise_shrincs_error("sign", rc);
    }

    mp_obj_t res = mp_obj_new_bytes(g_sig_buf, sig_len);
    shrincs_memzero(g_sig_buf, sizeof(g_sig_buf));
    return res;
}
STATIC MP_DEFINE_CONST_FUN_OBJ_KW(mod_shrincs_sign_obj, 2, mod_shrincs_sign);

/* shrincs.verify(pubkey, message, signature, ctx=b"") -> bool */
STATIC mp_obj_t mod_shrincs_verify(
    size_t n_args,
    const mp_obj_t *pos_args,
    mp_map_t *kw_args
) {
    enum { ARG_pubkey, ARG_message, ARG_signature, ARG_ctx };
    static const mp_arg_t allowed_args[] = {
        { MP_QSTR_pubkey, MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_message, MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_signature, MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_ctx, MP_ARG_OBJ, { .u_obj = mp_const_none } },
    };
    mp_arg_val_t args[MP_ARRAY_SIZE(allowed_args)];
    mp_arg_parse_all(
        n_args, pos_args, kw_args, MP_ARRAY_SIZE(allowed_args), allowed_args, args
    );

    mp_buffer_info_t pk_buf;
    mp_buffer_info_t msg_buf;
    mp_buffer_info_t sig_buf;
    mp_buffer_info_t ctx_buf = { .buf = NULL, .len = 0 };
    mp_get_buffer_raise(args[ARG_pubkey].u_obj, &pk_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(args[ARG_message].u_obj, &msg_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(args[ARG_signature].u_obj, &sig_buf, MP_BUFFER_READ);
    if (pk_buf.len != SHRINCS_PUBKEY_BYTES) {
        mp_raise_ValueError("pubkey must be 48 bytes");
    }
    if (args[ARG_ctx].u_obj != mp_const_none) {
        mp_get_buffer_raise(args[ARG_ctx].u_obj, &ctx_buf, MP_BUFFER_READ);
    }
    if (ctx_buf.len > SHRINCS_MAX_CTX_BYTES) {
        mp_raise_ValueError("ctx exceeds 255 bytes");
    }

    wdt_feed(WDT_DEVICE_0);
    int rc = shrincs_verify(
        &K210_HW_BACKEND,
        (const uint8_t *)msg_buf.buf,
        msg_buf.len,
        (const uint8_t *)sig_buf.buf,
        sig_buf.len,
        (const uint8_t *)ctx_buf.buf,
        ctx_buf.len,
        (const uint8_t *)pk_buf.buf
    );
    wdt_feed(WDT_DEVICE_0);
    if (rc < 0) {
        raise_shrincs_error("verify", rc);
    }
    return mp_obj_new_bool(rc == 1);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_KW(mod_shrincs_verify_obj, 3, mod_shrincs_verify);

/* shrincs.p521_sign(priv, message) -> bytes(132) */
STATIC mp_obj_t mod_shrincs_p521_sign(mp_obj_t priv_obj, mp_obj_t msg_obj) {
    mp_buffer_info_t priv_buf;
    mp_buffer_info_t msg_buf;
    mp_get_buffer_raise(priv_obj, &priv_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(msg_obj, &msg_buf, MP_BUFFER_READ);
    if (priv_buf.len != P521_SCALAR_BYTES) {
        mp_raise_ValueError("p521 priv must be 66 bytes");
    }

    uint8_t sig[P521_SIG_BYTES];
    wdt_feed(WDT_DEVICE_0);
    int rc = p521_sign(
        (const uint8_t *)priv_buf.buf,
        (const uint8_t *)msg_buf.buf,
        msg_buf.len,
        sig
    );
    wdt_feed(WDT_DEVICE_0);
    if (rc != 0) {
        shrincs_memzero(sig, sizeof(sig));
        raise_shrincs_error("p521_sign", rc);
    }
    mp_obj_t res = mp_obj_new_bytes(sig, sizeof(sig));
    shrincs_memzero(sig, sizeof(sig));
    return res;
}
STATIC MP_DEFINE_CONST_FUN_OBJ_2(mod_shrincs_p521_sign_obj, mod_shrincs_p521_sign);

/* shrincs.p521_verify(pub, message, signature) -> bool */
STATIC mp_obj_t mod_shrincs_p521_verify(
    mp_obj_t pub_obj,
    mp_obj_t msg_obj,
    mp_obj_t sig_obj
) {
    mp_buffer_info_t pub_buf;
    mp_buffer_info_t msg_buf;
    mp_buffer_info_t sig_buf;
    mp_get_buffer_raise(pub_obj, &pub_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(msg_obj, &msg_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(sig_obj, &sig_buf, MP_BUFFER_READ);
    if (pub_buf.len != P521_PUBKEY_UNCOMPRESSED_BYTES) {
        mp_raise_ValueError("p521 pub must be 133 bytes");
    }
    if (sig_buf.len != P521_SIG_BYTES) {
        mp_raise_ValueError("p521 sig must be 132 bytes");
    }

    wdt_feed(WDT_DEVICE_0);
    int rc = p521_verify(
        (const uint8_t *)pub_buf.buf,
        (const uint8_t *)msg_buf.buf,
        msg_buf.len,
        (const uint8_t *)sig_buf.buf
    );
    wdt_feed(WDT_DEVICE_0);
    if (rc < 0) {
        raise_shrincs_error("p521_verify", rc);
    }
    return mp_obj_new_bool(rc == 1);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_3(mod_shrincs_p521_verify_obj, mod_shrincs_p521_verify);

/* shrincs.clear_cache() -> None */
STATIC mp_obj_t mod_shrincs_clear_cache(void) {
    shrincs_memzero(&g_bxmss8_cache, sizeof(g_bxmss8_cache));
    shrincs_memzero(&g_sl_top_cache, sizeof(g_sl_top_cache));
    shrincs_memzero(g_sig_buf, sizeof(g_sig_buf));
    return mp_const_none;
}
STATIC MP_DEFINE_CONST_FUN_OBJ_0(mod_shrincs_clear_cache_obj, mod_shrincs_clear_cache);

STATIC const mp_rom_map_elem_t shrincs_module_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR_shrincs) },
    { MP_ROM_QSTR(MP_QSTR_hkdf_sha256), MP_ROM_PTR(&mod_shrincs_hkdf_sha256_obj) },
    { MP_ROM_QSTR(MP_QSTR_keygen), MP_ROM_PTR(&mod_shrincs_keygen_obj) },
    { MP_ROM_QSTR(MP_QSTR_is_pruned_top1), MP_ROM_PTR(&mod_shrincs_is_pruned_top1_obj) },
    { MP_ROM_QSTR(MP_QSTR_build_sl_cache), MP_ROM_PTR(&mod_shrincs_build_sl_cache_obj) },
    { MP_ROM_QSTR(MP_QSTR_pubkey_from_seckey), MP_ROM_PTR(&mod_shrincs_pubkey_from_seckey_obj) },
    { MP_ROM_QSTR(MP_QSTR_p521_pubkey_from_priv), MP_ROM_PTR(&mod_shrincs_p521_pubkey_from_priv_obj) },
    { MP_ROM_QSTR(MP_QSTR_sign), MP_ROM_PTR(&mod_shrincs_sign_obj) },
    { MP_ROM_QSTR(MP_QSTR_verify), MP_ROM_PTR(&mod_shrincs_verify_obj) },
    { MP_ROM_QSTR(MP_QSTR_p521_sign), MP_ROM_PTR(&mod_shrincs_p521_sign_obj) },
    { MP_ROM_QSTR(MP_QSTR_p521_verify), MP_ROM_PTR(&mod_shrincs_p521_verify_obj) },
    { MP_ROM_QSTR(MP_QSTR_clear_cache), MP_ROM_PTR(&mod_shrincs_clear_cache_obj) },
    { MP_ROM_QSTR(MP_QSTR_SEED_BYTES), MP_ROM_INT(SHRINCS_SEED_BYTES) },
    { MP_ROM_QSTR(MP_QSTR_SECKEY_BYTES), MP_ROM_INT(SHRINCS_SECKEY_BYTES) },
    { MP_ROM_QSTR(MP_QSTR_PUBKEY_BYTES), MP_ROM_INT(SHRINCS_PUBKEY_BYTES) },
    { MP_ROM_QSTR(MP_QSTR_STATEFUL_SIG_BYTES), MP_ROM_INT(SHRINCS_POC_STATEFUL_SIG_BYTES) },
    { MP_ROM_QSTR(MP_QSTR_STATELESS_SIG_BYTES), MP_ROM_INT(SHRINCS_POC_STATELESS_SIG_BYTES) },
    { MP_ROM_QSTR(MP_QSTR_P521_SCALAR_BYTES), MP_ROM_INT(P521_SCALAR_BYTES) },
    { MP_ROM_QSTR(MP_QSTR_P521_PUBKEY_BYTES), MP_ROM_INT(P521_PUBKEY_UNCOMPRESSED_BYTES) },
    { MP_ROM_QSTR(MP_QSTR_P521_SIG_BYTES), MP_ROM_INT(P521_SIG_BYTES) },
    { MP_ROM_QSTR(MP_QSTR_FXMSS_SHAPE_BALANCED), MP_ROM_INT(SHRINCS_POC_FXMSS_SHAPE_BALANCED) },
    { MP_ROM_QSTR(MP_QSTR_FXMSS_DEPTH), MP_ROM_INT(SHRINCS_POC_FXMSS_DEPTH) },
    { MP_ROM_QSTR(MP_QSTR_MAX_LEAVES), MP_ROM_INT(SHRINCS_POC_FXMSS_MAX_LEAVES) },
};
STATIC MP_DEFINE_CONST_DICT(shrincs_module_globals, shrincs_module_globals_table);

const mp_obj_module_t shrincs_user_cmodule = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&shrincs_module_globals,
};

MP_REGISTER_MODULE(MP_QSTR_shrincs, shrincs_user_cmodule, MODULE_SHRINCS_ENABLED);
