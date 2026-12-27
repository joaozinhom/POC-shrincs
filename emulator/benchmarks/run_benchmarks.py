#!/usr/bin/env python3
"""Consolidated SHRINCS POC benchmark runner (Host Native C + K210 RV64 Renode).

Produces both:
  1. Pure SHRINCS (no P-521) Stateful (BXMSS-8) vs Stateless (SLH-DSA) comparison
  2. Full consolidated table across Pure SHRINCS, Pure P-521, Hybrid, and HKDF/KEF

Fidelity boundary:
  - Host C timings are measured on the host CPU (not K210).
  - K210 RV64 minstret and K210Sha256/K210Aes counters are exact within Renode.
  - Renode host wall time is emulation time, not physical K210 silicon speed.
  - Physical K210 wall-clock seconds remain not_measured until WP6 hardware
    mcycle calibration supplies real device measurements.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from shrincs_poc.device_bridge import (  # noqa: E402
    K210EmulatorBridge,
    NativeCBridge,
    POC_FXMSS_DEPTH,
    POC_FXMSS_SHAPE_BALANCED,
    RPC_ELF,
)
from shrincs_poc.export import encode_animated_ur_parts  # noqa: E402

DEFAULT_MSG = b"Krux SHRINCS benchmark message 32B"
DEFAULT_CTX = b"krux-shrincs-message-v1"
DEFAULT_HYB_CTX = b"krux-shrincs-p521-psbt-v1"
DEFAULT_KEF_PIN = b"krux-poc-pin"
DEFAULT_KEF_SALT = b"krux-shrincs-kef-v20"
DEFAULT_KEF_IV = bytes(range(12))

SHA_RE = re.compile(
    r"resets=(\d+)\s+starts=(\d+)\s+compressions=(\d+)\s+fifo_writes=(\d+)"
)


@dataclass
class BenchRow:
    key: str
    category: str
    operation: str
    output_bytes: str
    host_ms: float | None = None
    k210_minstret: int | None = None
    k210_sha_starts: int | None = None
    k210_sha_compressions: int | None = None
    k210_aes_stats: str = "-"
    renode_wall_s: float | None = None
    ur_qr_parts: int | None = None


def _parse_sha_stats(stats: str) -> tuple[int | None, int | None]:
    m = SHA_RE.search(stats or "")
    if not m:
        return None, None
    return int(m.group(2)), int(m.group(3))


def _time_host_ms(fn, iters: int = 1) -> tuple[Any, float]:
    t0 = time.perf_counter()
    res = None
    for _ in range(iters):
        res = fn()
    dt_ms = (time.perf_counter() - t0) * 1000.0 / iters
    return res, dt_ms


def _measure_k210(fn) -> tuple[Any, float]:
    t0 = time.monotonic()
    res = fn()
    return res, time.monotonic() - t0


def _find_size_binary() -> str:
    cross_prefix = os.environ.get("CROSS_PREFIX", "")
    if cross_prefix:
        cand = f"{cross_prefix}size"
        if Path(cand).is_file() or shutil.which(cand):
            return cand
    for name in (
        "riscv-none-elf-size",
        "riscv64-none-elf-size",
        "riscv64-unknown-elf-size",
    ):
        found = shutil.which(name)
        if found:
            return found
    xpack = (
        Path.home() / ".local/xpacks/riscv-none-elf-gcc/"
        "xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-size"
    )
    if xpack.is_file():
        return str(xpack)
    return "size"


def read_elf_size(elf_path: Path = RPC_ELF) -> dict[str, int] | None:
    if not elf_path.is_file():
        return None
    cmd = [_find_size_binary(), str(elf_path)]
    try:
        out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    if len(lines) < 2:
        return None
    parts = lines[1].split()
    if len(parts) < 4:
        return None
    return {
        "text": int(parts[0]),
        "data": int(parts[1]),
        "bss": int(parts[2]),
        "total": int(parts[3]),
    }


def run_benchmark_suite(
    mode: str = "all",
    scope: str = "all",
    renode_bin: Path | None = None,
) -> dict[str, Any]:
    run_host = mode in ("host", "all")
    run_k210 = mode in ("k210", "all")
    include_extras = scope == "all"

    frames = [hashlib.sha256(b"f1").digest(), hashlib.sha256(b"f2").digest()]
    msg = DEFAULT_MSG
    ctx = DEFAULT_CTX
    hyb_ctx = DEFAULT_HYB_CTX

    rows_by_key: dict[str, BenchRow] = {}
    order: list[str] = []

    def upsert(
        key: str,
        category: str,
        operation: str,
        output_bytes: str,
        **updates: Any,
    ) -> None:
        if key not in rows_by_key:
            rows_by_key[key] = BenchRow(
                key=key,
                category=category,
                operation=operation,
                output_bytes=output_bytes,
            )
            order.append(key)
        row = rows_by_key[key]
        for attr, val in updates.items():
            if val is not None:
                setattr(row, attr, val)

    native = NativeCBridge()
    seed = native.derive_seed_hkdf(frames).seed

    if run_host:
        if include_extras:
            seed_res, dt = _time_host_ms(lambda: native.derive_seed_hkdf(frames), 200)
            seed = seed_res.seed
            upsert(
                "hkdf_seed",
                "Support",
                "HKDF seed derive (2 frames -> 48B)",
                "48 B",
                host_ms=dt,
            )

        # Pure SHRINCS (no P-521)
        kg_pure, dt = _time_host_ms(
            lambda: native.keygen_shrincs_only(
                seed, POC_FXMSS_SHAPE_BALANCED, POC_FXMSS_DEPTH
            ),
            3,
        )
        upsert(
            "shrincs_keygen_pure",
            "Pure SHRINCS",
            "SHRINCS keygen (pure BXMSS-8, no P-521)",
            "82 B sk / 48 B pk",
            host_ms=dt,
        )

        _, dt = _time_host_ms(
            lambda: native.derive_shrincs_pubkey(kg_pure.seckey), 5000
        )
        upsert(
            "shrincs_derive_pk",
            "Pure SHRINCS",
            "SHRINCS derive pubkey from seckey",
            "48 B",
            host_ms=dt,
        )

        sl_cache_res, dt = _time_host_ms(
            lambda: native.build_sl_top_cache(kg_pure.seckey), 3
        )
        upsert(
            "shrincs_build_sl_cache",
            "Pure SHRINCS",
            "SHRINCS build SL top-tree cache (recovery)",
            f"{len(sl_cache_res.sl_top_cache):,d} B",
            host_ms=dt,
        )

        sf_cached, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_pure.seckey,
                msg,
                ctx=ctx,
                use_stateful=True,
                use_flash_store_then_sign=False,
                state_ctr=0,
                bxmss8_cache=kg_pure.bxmss8_cache,
            ),
            50,
        )
        sf_qr_parts = len(encode_animated_ur_parts(sf_cached.shrincs_sig, 200))
        upsert(
            "shrincs_sign_sf_cached",
            "Pure SHRINCS",
            "SHRINCS sign stateful (BXMSS-8 cached + self-verify)",
            f"{len(sf_cached.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=sf_qr_parts,
        )

        sf_uncached, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_pure.seckey,
                msg,
                ctx=ctx,
                use_stateful=True,
                use_flash_store_then_sign=False,
                state_ctr=0,
                bxmss8_cache=None,
            ),
            5,
        )
        upsert(
            "shrincs_sign_sf_uncached",
            "Pure SHRINCS",
            "SHRINCS sign stateful (BXMSS-8 uncached + self-verify)",
            f"{len(sf_uncached.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=sf_qr_parts,
        )

        sl_cached, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_pure.seckey,
                msg,
                ctx=ctx,
                use_stateful=False,
                use_flash_store_then_sign=False,
                sl_top_cache=kg_pure.sl_top_cache,
            ),
            2,
        )
        sl_qr_parts = len(encode_animated_ur_parts(sl_cached.shrincs_sig, 200))
        upsert(
            "shrincs_sign_sl_cached",
            "Pure SHRINCS",
            "SHRINCS sign stateless (SL top cached + self-verify)",
            f"{len(sl_cached.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=sl_qr_parts,
        )

        sl_sig, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_pure.seckey,
                msg,
                ctx=ctx,
                use_stateful=False,
                use_flash_store_then_sign=False,
                sl_top_cache=None,
            ),
            2,
        )
        assert sl_cached.shrincs_sig == sl_sig.shrincs_sig
        upsert(
            "shrincs_sign_sl",
            "Pure SHRINCS",
            "SHRINCS sign stateless (SLH-DSA uncached + self-verify)",
            f"{len(sl_sig.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=sl_qr_parts,
        )

        _, dt = _time_host_ms(
            lambda: native.verify_shrincs(
                kg_pure.pubkey, msg, sf_cached.shrincs_sig, ctx=ctx
            ),
            200,
        )
        upsert(
            "shrincs_verify_sf",
            "Pure SHRINCS",
            "SHRINCS verify stateful (660 B)",
            "bool (660 B sig)",
            host_ms=dt,
        )

        _, dt = _time_host_ms(
            lambda: native.verify_shrincs(
                kg_pure.pubkey, msg, sl_sig.shrincs_sig, ctx=ctx
            ),
            50,
        )
        upsert(
            "shrincs_verify_sl",
            "Pure SHRINCS",
            "SHRINCS verify stateless (5,777 B)",
            "bool (5,777 B sig)",
            host_ms=dt,
        )

        if include_extras:
            # Pure P-521 (non-normative)
            p5_kg, dt = _time_host_ms(lambda: native.p521_keygen(seed), 10)
            upsert(
                "p521_keygen",
                "Pure P-521",
                "P-521 keygen from seed",
                "66 B priv / 133 B pub",
                host_ms=dt,
            )

            _, dt = _time_host_ms(
                lambda: native.derive_p521_pubkey(p5_kg.p521_priv), 10
            )
            upsert(
                "p521_derive_pk",
                "Pure P-521",
                "P-521 derive pubkey from priv",
                "133 B",
                host_ms=dt,
            )

            p5_sig, dt = _time_host_ms(
                lambda: native.p521_sign(p5_kg.p521_priv, msg), 10
            )
            upsert(
                "p521_sign",
                "Pure P-521",
                "P-521 ECDSA sign (SHA-512 + RFC 6979)",
                f"{len(p5_sig.p521_sig)} B",
                host_ms=dt,
            )

            _, dt = _time_host_ms(
                lambda: native.p521_verify(p5_kg.p521_pub, msg, p5_sig.p521_sig), 10
            )
            upsert(
                "p521_verify",
                "Pure P-521",
                "P-521 ECDSA verify",
                "bool (132 B sig)",
                host_ms=dt,
            )

            # Hybrid SHRINCS + P-521
            kg_hyb, dt = _time_host_ms(
                lambda: native.keygen(
                    seed, POC_FXMSS_SHAPE_BALANCED, POC_FXMSS_DEPTH, include_p521=True
                ),
                3,
            )
            upsert(
                "hybrid_keygen",
                "Hybrid",
                "Hybrid keygen (SHRINCS BXMSS-8 + P-521 + flash)",
                "82B+66B / 48B+133B",
                host_ms=dt,
            )

            hyb_sf, dt = _time_host_ms(
                lambda: native.sign_hybrid_p521(
                    kg_hyb.seckey,
                    kg_hyb.p521_priv,
                    kg_hyb.p521_pub,
                    msg,
                    ctx=hyb_ctx,
                    use_stateful=True,
                    use_flash_store_then_sign=False,
                    state_ctr=0,
                    bxmss8_cache=kg_hyb.bxmss8_cache,
                ),
                5,
            )
            upsert(
                "hybrid_sign_sf",
                "Hybrid",
                "Hybrid sign stateful (cached 660B + P-521 + verify)",
                "792 B (660+132)",
                host_ms=dt,
            )

            hyb_sl, dt = _time_host_ms(
                lambda: native.sign_hybrid_p521(
                    kg_hyb.seckey,
                    kg_hyb.p521_priv,
                    kg_hyb.p521_pub,
                    msg,
                    ctx=hyb_ctx,
                    use_stateful=False,
                    use_flash_store_then_sign=False,
                    sl_top_cache=kg_hyb.sl_top_cache,
                ),
                2,
            )
            upsert(
                "hybrid_sign_sl",
                "Hybrid",
                "Hybrid sign stateless (SLH-DSA 5777B + P-521 + verify)",
                "5,909 B (5777+132)",
                host_ms=dt,
            )

            _, dt = _time_host_ms(
                lambda: native.verify_hybrid_p521(
                    kg_hyb.pubkey,
                    kg_hyb.p521_pub,
                    msg,
                    hyb_sf.shrincs_sig,
                    hyb_sf.p521_sig or b"",
                    ctx=hyb_ctx,
                ),
                10,
            )
            upsert(
                "hybrid_verify_sf",
                "Hybrid",
                "Hybrid verify stateful (SHRINCS + P-521)",
                "bool (792 B)",
                host_ms=dt,
            )

            _, dt = _time_host_ms(
                lambda: native.verify_hybrid_p521(
                    kg_hyb.pubkey,
                    kg_hyb.p521_pub,
                    msg,
                    hyb_sl.shrincs_sig,
                    hyb_sl.p521_sig or b"",
                    ctx=hyb_ctx,
                ),
                10,
            )
            upsert(
                "hybrid_verify_sl",
                "Hybrid",
                "Hybrid verify stateless (SHRINCS + P-521)",
                "bool (5,909 B)",
                host_ms=dt,
            )

            # KEF v20
            blob = kg_hyb.seckey + kg_hyb.p521_priv
            kenc, dt = _time_host_ms(
                lambda: native.kef_encrypt(
                    blob, DEFAULT_KEF_PIN, DEFAULT_KEF_SALT, DEFAULT_KEF_IV, 1000
                ),
                10,
            )
            upsert(
                "kef_enc_1k",
                "Support",
                "KEF v20 encrypt (148 B, 1,000 iters)",
                f"{len(kenc.data)} B",
                host_ms=dt,
            )

            _, dt = _time_host_ms(
                lambda: native.kef_decrypt(
                    kenc.data, DEFAULT_KEF_PIN, DEFAULT_KEF_SALT, 1000
                ),
                10,
            )
            upsert(
                "kef_dec_1k",
                "Support",
                "KEF v20 decrypt (148 B, 1,000 iters)",
                "148 B",
                host_ms=dt,
            )

    if run_k210:
        with tempfile.TemporaryDirectory(prefix="k210_bench_") as td:
            emu = K210EmulatorBridge(
                renode_bin=renode_bin, state_sector_path=Path(td) / "state.bin"
            )

            def _record_k210(
                key: str,
                category: str,
                operation: str,
                output_bytes: str,
                res: Any,
                wall_s: float,
                ur_qr_parts: int | None = None,
            ) -> None:
                starts, comps = _parse_sha_stats(getattr(res, "sha256_stats", ""))
                aes = getattr(res, "aes_stats", "") or "-"
                upsert(
                    key,
                    category,
                    operation,
                    output_bytes,
                    k210_minstret=res.minstret,
                    k210_sha_starts=starts,
                    k210_sha_compressions=comps,
                    k210_aes_stats=aes,
                    renode_wall_s=wall_s,
                    ur_qr_parts=ur_qr_parts,
                )

            if include_extras:
                s_res, dt = _measure_k210(lambda: emu.derive_seed_hkdf(frames))
                seed = s_res.seed
                _record_k210(
                    "hkdf_seed",
                    "Support",
                    "HKDF seed derive (2 frames -> 48B)",
                    "48 B",
                    s_res,
                    dt,
                )

            # Pure SHRINCS (no P-521)
            kg_pure, dt = _measure_k210(
                lambda: emu.keygen_shrincs_only(
                    seed, POC_FXMSS_SHAPE_BALANCED, POC_FXMSS_DEPTH
                )
            )
            _record_k210(
                "shrincs_keygen_pure",
                "Pure SHRINCS",
                "SHRINCS keygen (pure BXMSS-8, no P-521)",
                "82 B sk / 48 B pk",
                kg_pure,
                dt,
            )

            sh_pk, dt = _measure_k210(lambda: emu.derive_shrincs_pubkey(kg_pure.seckey))
            _record_k210(
                "shrincs_derive_pk",
                "Pure SHRINCS",
                "SHRINCS derive pubkey from seckey",
                "48 B",
                sh_pk,
                dt,
            )

            sl_cache_res, dt = _measure_k210(
                lambda: emu.build_sl_top_cache(kg_pure.seckey)
            )
            _record_k210(
                "shrincs_build_sl_cache",
                "Pure SHRINCS",
                "SHRINCS build SL top-tree cache (recovery)",
                f"{len(sl_cache_res.sl_top_cache):,d} B",
                sl_cache_res,
                dt,
            )

            sf_cached, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    kg_pure.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=True,
                    use_flash_store_then_sign=False,
                    state_ctr=0,
                    bxmss8_cache=kg_pure.bxmss8_cache,
                )
            )
            sf_qr = len(encode_animated_ur_parts(sf_cached.shrincs_sig, 200))
            _record_k210(
                "shrincs_sign_sf_cached",
                "Pure SHRINCS",
                "SHRINCS sign stateful (BXMSS-8 cached + self-verify)",
                f"{len(sf_cached.shrincs_sig)} B",
                sf_cached,
                dt,
                ur_qr_parts=sf_qr,
            )

            sf_uncached, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    kg_pure.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=True,
                    use_flash_store_then_sign=False,
                    state_ctr=1,
                    bxmss8_cache=None,
                )
            )
            _record_k210(
                "shrincs_sign_sf_uncached",
                "Pure SHRINCS",
                "SHRINCS sign stateful (BXMSS-8 uncached + self-verify)",
                f"{len(sf_uncached.shrincs_sig)} B",
                sf_uncached,
                dt,
                ur_qr_parts=sf_qr,
            )

            sl_cached, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    kg_pure.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=False,
                    use_flash_store_then_sign=False,
                    sl_top_cache=kg_pure.sl_top_cache,
                )
            )
            sl_qr = len(encode_animated_ur_parts(sl_cached.shrincs_sig, 200))
            _record_k210(
                "shrincs_sign_sl_cached",
                "Pure SHRINCS",
                "SHRINCS sign stateless (SL top cached + self-verify)",
                f"{len(sl_cached.shrincs_sig)} B",
                sl_cached,
                dt,
                ur_qr_parts=sl_qr,
            )

            sl_sig, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    kg_pure.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=False,
                    use_flash_store_then_sign=False,
                    sl_top_cache=None,
                )
            )
            assert sl_cached.shrincs_sig == sl_sig.shrincs_sig
            _record_k210(
                "shrincs_sign_sl",
                "Pure SHRINCS",
                "SHRINCS sign stateless (SLH-DSA uncached + self-verify)",
                f"{len(sl_sig.shrincs_sig)} B",
                sl_sig,
                dt,
                ur_qr_parts=sl_qr,
            )

            v_sf, dt = _measure_k210(
                lambda: emu.verify_shrincs(
                    kg_pure.pubkey, msg, sf_cached.shrincs_sig, ctx=ctx
                )
            )
            assert v_sf.valid is True
            _record_k210(
                "shrincs_verify_sf",
                "Pure SHRINCS",
                "SHRINCS verify stateful (660 B)",
                "bool (660 B sig)",
                v_sf,
                dt,
            )

            v_sl, dt = _measure_k210(
                lambda: emu.verify_shrincs(
                    kg_pure.pubkey, msg, sl_sig.shrincs_sig, ctx=ctx
                )
            )
            assert v_sl.valid is True
            _record_k210(
                "shrincs_verify_sl",
                "Pure SHRINCS",
                "SHRINCS verify stateless (5,777 B)",
                "bool (5,777 B sig)",
                v_sl,
                dt,
            )

            if include_extras:
                # Pure P-521
                p5_kg, dt = _measure_k210(lambda: emu.p521_keygen(seed))
                _record_k210(
                    "p521_keygen",
                    "Pure P-521",
                    "P-521 keygen from seed",
                    "66 B priv / 133 B pub",
                    p5_kg,
                    dt,
                )

                p5_pk, dt = _measure_k210(
                    lambda: emu.derive_p521_pubkey(p5_kg.p521_priv)
                )
                _record_k210(
                    "p521_derive_pk",
                    "Pure P-521",
                    "P-521 derive pubkey from priv",
                    "133 B",
                    p5_pk,
                    dt,
                )

                p5_sig, dt = _measure_k210(lambda: emu.p521_sign(p5_kg.p521_priv, msg))
                _record_k210(
                    "p521_sign",
                    "Pure P-521",
                    "P-521 ECDSA sign (SHA-512 + RFC 6979)",
                    f"{len(p5_sig.p521_sig)} B",
                    p5_sig,
                    dt,
                )

                p5_v, dt = _measure_k210(
                    lambda: emu.p521_verify(p5_kg.p521_pub, msg, p5_sig.p521_sig)
                )
                assert p5_v.valid is True
                _record_k210(
                    "p521_verify",
                    "Pure P-521",
                    "P-521 ECDSA verify",
                    "bool (132 B sig)",
                    p5_v,
                    dt,
                )

                # Hybrid SHRINCS + P-521
                kg_hyb, dt = _measure_k210(
                    lambda: emu.keygen(
                        seed,
                        POC_FXMSS_SHAPE_BALANCED,
                        POC_FXMSS_DEPTH,
                        include_p521=True,
                    )
                )
                _record_k210(
                    "hybrid_keygen",
                    "Hybrid",
                    "Hybrid keygen (SHRINCS BXMSS-8 + P-521 + flash)",
                    "82B+66B / 48B+133B",
                    kg_hyb,
                    dt,
                )

                hyb_sf, dt = _measure_k210(
                    lambda: emu.sign_hybrid_p521(
                        kg_hyb.seckey,
                        kg_hyb.p521_priv,
                        kg_hyb.p521_pub,
                        msg,
                        ctx=hyb_ctx,
                        use_stateful=True,
                        use_flash_store_then_sign=True,
                        bxmss8_cache=kg_hyb.bxmss8_cache,
                    )
                )
                _record_k210(
                    "hybrid_sign_sf",
                    "Hybrid",
                    "Hybrid sign stateful (cached 660B + P-521 + verify)",
                    "792 B (660+132)",
                    hyb_sf,
                    dt,
                )

                hyb_sl, dt = _measure_k210(
                    lambda: emu.sign_hybrid_p521(
                        kg_hyb.seckey,
                        kg_hyb.p521_priv,
                        kg_hyb.p521_pub,
                        msg,
                        ctx=hyb_ctx,
                        use_stateful=False,
                        use_flash_store_then_sign=False,
                        sl_top_cache=kg_hyb.sl_top_cache,
                    )
                )
                _record_k210(
                    "hybrid_sign_sl",
                    "Hybrid",
                    "Hybrid sign stateless (SLH-DSA 5777B + P-521 + verify)",
                    "5,909 B (5777+132)",
                    hyb_sl,
                    dt,
                )

                hv_sf, dt = _measure_k210(
                    lambda: emu.verify_hybrid_p521(
                        kg_hyb.pubkey,
                        kg_hyb.p521_pub,
                        msg,
                        hyb_sf.shrincs_sig,
                        hyb_sf.p521_sig or b"",
                        ctx=hyb_ctx,
                    )
                )
                assert hv_sf.valid is True
                _record_k210(
                    "hybrid_verify_sf",
                    "Hybrid",
                    "Hybrid verify stateful (SHRINCS + P-521)",
                    "bool (792 B)",
                    hv_sf,
                    dt,
                )

                hv_sl, dt = _measure_k210(
                    lambda: emu.verify_hybrid_p521(
                        kg_hyb.pubkey,
                        kg_hyb.p521_pub,
                        msg,
                        hyb_sl.shrincs_sig,
                        hyb_sl.p521_sig or b"",
                        ctx=hyb_ctx,
                    )
                )
                assert hv_sl.valid is True
                _record_k210(
                    "hybrid_verify_sl",
                    "Hybrid",
                    "Hybrid verify stateless (SHRINCS + P-521)",
                    "bool (5,909 B)",
                    hv_sl,
                    dt,
                )

                # KEF v20
                blob = kg_hyb.seckey + kg_hyb.p521_priv
                kenc, dt = _measure_k210(
                    lambda: emu.kef_encrypt(
                        blob, DEFAULT_KEF_PIN, DEFAULT_KEF_SALT, DEFAULT_KEF_IV, 1000
                    )
                )
                _record_k210(
                    "kef_enc_1k",
                    "Support",
                    "KEF v20 encrypt (148 B, 1,000 iters)",
                    f"{len(kenc.data)} B",
                    kenc,
                    dt,
                )

                kdec, dt = _measure_k210(
                    lambda: emu.kef_decrypt(
                        kenc.data, DEFAULT_KEF_PIN, DEFAULT_KEF_SALT, 1000
                    )
                )
                assert kdec.data == blob
                _record_k210(
                    "kef_dec_1k",
                    "Support",
                    "KEF v20 decrypt (148 B, 1,000 iters)",
                    "148 B",
                    kdec,
                    dt,
                )

    ordered_rows = [rows_by_key[k] for k in order]
    sf_c = rows_by_key.get("shrincs_sign_sf_cached")
    sf_u = rows_by_key.get("shrincs_sign_sf_uncached")
    sl_c = rows_by_key.get("shrincs_sign_sl_cached")
    sl = rows_by_key.get("shrincs_sign_sl")
    v_sf_row = rows_by_key.get("shrincs_verify_sf")
    v_sl_row = rows_by_key.get("shrincs_verify_sl")

    def _ratio(a: float | int | None, b: float | int | None) -> float | None:
        if a is None or b is None or b == 0:
            return None
        return round(float(a) / float(b), 2)

    comparison = {
        "signature_bytes": {"stateful_bxmss8": 660, "stateless_slh_dsa": 5777},
        "signature_size_ratio": round(5777 / 660, 2),
        "cache_bytes": {
            "stateful_bxmss8": 8176,
            "stateless_top_xmss": 16368,
            "total": 24544,
        },
        "ur_qr_parts_200b": {
            "stateful_bxmss8": sf_c.ur_qr_parts if sf_c else None,
            "stateless_slh_dsa": sl.ur_qr_parts if sl else None,
        },
        "host_sign_ratio_sl_over_sf_cached": _ratio(
            sl.host_ms if sl else None, sf_c.host_ms if sf_c else None
        ),
        "host_sign_ratio_sl_over_sf_uncached": _ratio(
            sl.host_ms if sl else None, sf_u.host_ms if sf_u else None
        ),
        "host_sl_cache_speedup": _ratio(
            sl.host_ms if sl else None, sl_c.host_ms if sl_c else None
        ),
        "host_verify_ratio_sl_over_sf": _ratio(
            v_sl_row.host_ms if v_sl_row else None,
            v_sf_row.host_ms if v_sf_row else None,
        ),
        "k210_minstret_ratio_sl_over_sf_cached": _ratio(
            sl.k210_minstret if sl else None, sf_c.k210_minstret if sf_c else None
        ),
        "k210_minstret_ratio_sl_over_sf_uncached": _ratio(
            sl.k210_minstret if sl else None, sf_u.k210_minstret if sf_u else None
        ),
        "k210_minstret_sl_cache_speedup": _ratio(
            sl.k210_minstret if sl else None, sl_c.k210_minstret if sl_c else None
        ),
        "k210_sha_compressions_ratio_sl_over_sf_cached": _ratio(
            sl.k210_sha_compressions if sl else None,
            sf_c.k210_sha_compressions if sf_c else None,
        ),
        "k210_sha_compressions_sl_cache_speedup": _ratio(
            sl.k210_sha_compressions if sl else None,
            sl_c.k210_sha_compressions if sl_c else None,
        ),
        "k210_verify_minstret_ratio_sl_over_sf": _ratio(
            v_sl_row.k210_minstret if v_sl_row else None,
            v_sf_row.k210_minstret if v_sf_row else None,
        ),
    }

    return {
        "mode": mode,
        "scope": scope,
        "timing_claim_allowed": False,
        "physical_k210_wall_time": "not_measured",
        "elf_size": read_elf_size(),
        "stateful_vs_stateless": comparison,
        "rows": [asdict(r) for r in ordered_rows],
    }


def _fmt_ms(v: float | None) -> str:
    return "-" if v is None else f"{v:.3f} ms"


def _fmt_int(v: int | None) -> str:
    return "-" if v is None else f"{v:,d}"


def _fmt_sec(v: float | None) -> str:
    return "-" if v is None else f"{v:.2f} s"


def _fmt_ratio(v: float | None) -> str:
    return "-" if v is None else f"{v:.2f}x"


def format_markdown_report(report: dict[str, Any]) -> str:
    rows = {r["key"]: r for r in report["rows"]}
    cmp = report["stateful_vs_stateless"]
    sf_c = rows.get("shrincs_sign_sf_cached", {})
    sf_u = rows.get("shrincs_sign_sf_uncached", {})
    sl_c = rows.get("shrincs_sign_sl_cached", {})
    sl = rows.get("shrincs_sign_sl", {})
    v_sf = rows.get("shrincs_verify_sf", {})
    v_sl = rows.get("shrincs_verify_sl", {})
    kg_p = rows.get("shrincs_keygen_pure", {})
    pk_p = rows.get("shrincs_derive_pk", {})
    sl_build = rows.get("shrincs_build_sl_cache", {})

    lines = [
        f"## Pure SHRINCS (No P-521): Stateful (BXMSS-8) vs Stateless (SLH-DSA)",
        "",
        "| Metric | Stateful Cached (BXMSS-8) | Stateful Uncached (BXMSS-8) | Stateless Cached (SL Top) | Stateless Uncached (SLH-DSA) | SL Cache Speedup |",
        "|---|---:|---:|---:|---:|---:|",
        f"| Signature size | 660 B | 660 B | 5,777 B | 5,777 B | {_fmt_ratio(cmp['signature_size_ratio'])} (SL/SF) |",
        f"| Animated uUR QR parts (200B frag) | {sf_c.get('ur_qr_parts', '-')} | {sf_u.get('ur_qr_parts', '-')} | {sl_c.get('ur_qr_parts', '-')} | {sl.get('ur_qr_parts', '-')} | {_fmt_ratio((sl.get('ur_qr_parts') / sf_c.get('ur_qr_parts')) if sl.get('ur_qr_parts') and sf_c.get('ur_qr_parts') else None)} (SL/SF) |",
        f"| Sign Host C (ms) | {_fmt_ms(sf_c.get('host_ms'))} | {_fmt_ms(sf_u.get('host_ms'))} | {_fmt_ms(sl_c.get('host_ms'))} | {_fmt_ms(sl.get('host_ms'))} | {_fmt_ratio(cmp['host_sl_cache_speedup'])} |",
        f"| Sign K210 RV64 minstret | {_fmt_int(sf_c.get('k210_minstret'))} | {_fmt_int(sf_u.get('k210_minstret'))} | {_fmt_int(sl_c.get('k210_minstret'))} | {_fmt_int(sl.get('k210_minstret'))} | {_fmt_ratio(cmp['k210_minstret_sl_cache_speedup'])} |",
        f"| Sign K210Sha256 starts | {_fmt_int(sf_c.get('k210_sha_starts'))} | {_fmt_int(sf_u.get('k210_sha_starts'))} | {_fmt_int(sl_c.get('k210_sha_starts'))} | {_fmt_int(sl.get('k210_sha_starts'))} | {_fmt_ratio((sl.get('k210_sha_starts') / sl_c.get('k210_sha_starts')) if sl.get('k210_sha_starts') and sl_c.get('k210_sha_starts') else None)} |",
        f"| Sign SHA-256 compressions | {_fmt_int(sf_c.get('k210_sha_compressions'))} | {_fmt_int(sf_u.get('k210_sha_compressions'))} | {_fmt_int(sl_c.get('k210_sha_compressions'))} | {_fmt_int(sl.get('k210_sha_compressions'))} | {_fmt_ratio(cmp['k210_sha_compressions_sl_cache_speedup'])} |",
        f"| Verify Host C (ms) | {_fmt_ms(v_sf.get('host_ms'))} | {_fmt_ms(v_sf.get('host_ms'))} | {_fmt_ms(v_sl.get('host_ms'))} | {_fmt_ms(v_sl.get('host_ms'))} | {_fmt_ratio(cmp['host_verify_ratio_sl_over_sf'])} (SL/SF) |",
        f"| Verify K210 RV64 minstret | {_fmt_int(v_sf.get('k210_minstret'))} | {_fmt_int(v_sf.get('k210_minstret'))} | {_fmt_int(v_sl.get('k210_minstret'))} | {_fmt_int(v_sl.get('k210_minstret'))} | {_fmt_ratio(cmp['k210_verify_minstret_ratio_sl_over_sf'])} (SL/SF) |",
        f"| Verify SHA-256 compressions | {_fmt_int(v_sf.get('k210_sha_compressions'))} | {_fmt_int(v_sf.get('k210_sha_compressions'))} | {_fmt_int(v_sl.get('k210_sha_compressions'))} | {_fmt_int(v_sl.get('k210_sha_compressions'))} | {_fmt_ratio((v_sl.get('k210_sha_compressions') / v_sf.get('k210_sha_compressions')) if v_sl.get('k210_sha_compressions') and v_sf.get('k210_sha_compressions') else None)} (SL/SF) |",
        f"| Pure SHRINCS Keygen (one-time) | Host: {_fmt_ms(kg_p.get('host_ms'))} | K210 minstret: {_fmt_int(kg_p.get('k210_minstret'))} | Compressions: {_fmt_int(kg_p.get('k210_sha_compressions'))} | Cache: 24,544 B (8,176 SF + 16,368 SL) | - |",
        f"| Recovery Build SL Cache (one-time) | Host: {_fmt_ms(sl_build.get('host_ms'))} | K210 minstret: {_fmt_int(sl_build.get('k210_minstret'))} | Compressions: {_fmt_int(sl_build.get('k210_sha_compressions'))} | Cache: 16,368 B (Layer 4) | - |",
        f"| Derive 48B Pubkey from Seckey | Host: {_fmt_ms(pk_p.get('host_ms'))} | K210 minstret: {_fmt_int(pk_p.get('k210_minstret'))} | Compressions: {_fmt_int(pk_p.get('k210_sha_compressions'))} | memcpy + FP | - |",
        "",
        "## Consolidated Benchmark Table",
        "",
        "| Category | Operation | Output | Host C | K210 RV64 minstret | K210Sha256 starts | SHA-256 compressions | K210Aes | Renode Wall |",
        "|---|---|---:|---:|---:|---:|---:|---|---:|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['category']} | {r['operation']} | {r['output_bytes']} "
            f"| {_fmt_ms(r['host_ms'])} | {_fmt_int(r['k210_minstret'])} "
            f"| {_fmt_int(r['k210_sha_starts'])} | {_fmt_int(r['k210_sha_compressions'])} "
            f"| {r['k210_aes_stats']} | {_fmt_sec(r['renode_wall_s'])} |"
        )

    elf = report.get("elf_size")
    if elf:
        lines.append("")
        lines.append(
            f"ELF size (`k210_shrincs_rpc.elf`): `.text={elf['text']:,d} B`, "
            f"`.data={elf['data']:,d} B`, `.bss={elf['bss']:,d} B`, "
            f"`total={elf['total']:,d} B`."
        )
    lines.append(
        "Fidelity note: Host C timings are host CPU measurements; K210 RV64 minstret and "
        "MMIO counts are exact within Renode; physical K210 silicon wall-clock seconds are "
        "`not_measured` (`timing_claim_allowed=false`) until WP6 hardware calibration."
    )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run consolidated SHRINCS POC benchmarks and print Markdown tables."
    )
    parser.add_argument(
        "--mode",
        choices=("all", "host", "k210"),
        default="all",
        help="Benchmark backend(s): all (Host C + K210 RV64 Renode), host, or k210",
    )
    parser.add_argument(
        "--scope",
        choices=("all", "pure-shrincs"),
        default="all",
        help="Scope: all (Pure SHRINCS + P-521 + Hybrid + KEF) or pure-shrincs (no P-521)",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write full machine-readable JSON results",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_benchmark_suite(mode=args.mode, scope=args.scope)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print(format_markdown_report(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
