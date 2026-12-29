#!/usr/bin/env python3
"""Isolated benchmark: Hypertree Pruning (1 leftmost path, 9 subtree surrogates) + UXMSS-7.

Compares on BOTH Host Native C and K210 RV64 (Renode k210_amigo.repl + K210Sha256 HW):
  1. Baseline: Unpruned + BXMSS-8 (256 stateful leaves, 660 B sig)
  2. Baseline: Unpruned + UXMSS-7 (8 stateful leaves, 548..644 B sig)
  3. Target:   Pruned Top-1 (layer 4 leaf 0 real, 9 right-sibling subtrees surrogate)
               + UXMSS-7 (8 stateful leaves, 548..644 B sig)

Verifies byte-for-byte parity between Host C and K210 RV64 AND verifies every
produced signature against UNMODIFIED shrincs_verify() on:
  - Host C core
  - K210 RV64 firmware
  - Upstream pinned impl/shrincs.py (if present at ../shrincs-bip/impl/shrincs.py)
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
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
    POC_FXMSS_SHAPE_UNBALANCED,
)
from shrincs_poc.export import encode_animated_ur_parts  # noqa: E402

DEFAULT_MSG = b"Krux SHRINCS benchmark message 32B"
DEFAULT_CTX = b"krux-shrincs-message-v1"
UXMSS_DEPTH = 7

SHA_RE = re.compile(
    r"resets=(\d+)\s+starts=(\d+)\s+compressions=(\d+)\s+fifo_writes=(\d+)"
)


@dataclass
class Row:
    key: str
    profile: str
    operation: str
    output_bytes: str
    host_ms: float | None = None
    k210_minstret: int | None = None
    k210_sha_starts: int | None = None
    k210_sha_compressions: int | None = None
    renode_wall_s: float | None = None
    ur_qr_parts: int | None = None
    grind_trials: int | None = None
    upstream_verified: bool | None = None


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
    return res, (time.perf_counter() - t0) * 1000.0 / iters


def _measure_k210(fn) -> tuple[Any, float]:
    t0 = time.monotonic()
    res = fn()
    return res, time.monotonic() - t0


def _load_upstream_ref() -> Any | None:
    cand = os.environ.get("SHRINCS_BIP_REF")
    paths = [Path(cand)] if cand else [ROOT.parent / "shrincs-bip/impl/shrincs.py"]
    for p in paths:
        if p.is_file():
            spec = importlib.util.spec_from_file_location("upstream_shrincs_ref", p)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return mod
    return None


def _ratio(a: float | int | None, b: float | int | None) -> float | None:
    if a is None or b is None or b == 0:
        return None
    return round(float(a) / float(b), 2)


def run_experiment(mode: str = "all") -> dict[str, Any]:
    run_host = mode in ("host", "all")
    run_k210 = mode in ("k210", "all")
    upstream = _load_upstream_ref()

    native = NativeCBridge()
    frames = [hashlib.sha256(b"f1").digest(), hashlib.sha256(b"f2").digest()]
    seed = native.derive_seed_hkdf(frames).seed
    msg = DEFAULT_MSG
    ctx = DEFAULT_CTX

    rows_by_key: dict[str, Row] = {}
    order: list[str] = []

    def upsert(
        key: str,
        profile: str,
        operation: str,
        output_bytes: str,
        **updates: Any,
    ) -> None:
        if key not in rows_by_key:
            rows_by_key[key] = Row(
                key=key,
                profile=profile,
                operation=operation,
                output_bytes=output_bytes,
            )
            order.append(key)
        row = rows_by_key[key]
        for attr, val in updates.items():
            if val is not None:
                setattr(row, attr, val)

    def verify_upstream(pk: bytes, sig: bytes) -> bool | None:
        if upstream is None:
            return None
        return bool(upstream.shrincs_verify(msg, sig, ctx, pk))

    host_artifacts: dict[str, bytes] = {}
    uxmss7_all_leaves_host: list[dict[str, Any]] = []
    grind_trials_16_msgs: list[int] = []

    if run_host:
        # 1. Baseline: Unpruned + BXMSS-8
        kg_b8, dt = _time_host_ms(
            lambda: native.keygen_shrincs_only(
                seed, POC_FXMSS_SHAPE_BALANCED, POC_FXMSS_DEPTH, prune_top1=False
            ),
            3,
        )
        host_artifacts["kg_b8_pk"] = kg_b8.pubkey
        upsert(
            "b8_keygen",
            "Unpruned + BXMSS-8",
            "Keygen (pure)",
            "82B sk / 48B pk",
            host_ms=dt,
        )

        sf_b8_c, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_b8.seckey,
                msg,
                ctx=ctx,
                use_stateful=True,
                use_flash_store_then_sign=False,
                state_ctr=0,
                bxmss8_cache=kg_b8.bxmss8_cache,
            ),
            50,
        )
        upsert(
            "b8_sign_sf_cached",
            "Unpruned + BXMSS-8",
            "Sign stateful ctr=0 (cached + self-verify)",
            f"{len(sf_b8_c.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=len(encode_animated_ur_parts(sf_b8_c.shrincs_sig, 200)),
            upstream_verified=verify_upstream(kg_b8.pubkey, sf_b8_c.shrincs_sig),
        )

        sf_b8_u, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_b8.seckey,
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
            "b8_sign_sf_uncached",
            "Unpruned + BXMSS-8",
            "Sign stateful ctr=0 (uncached + self-verify)",
            f"{len(sf_b8_u.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=len(encode_animated_ur_parts(sf_b8_u.shrincs_sig, 200)),
        )

        sl_b8, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_b8.seckey,
                msg,
                ctx=ctx,
                use_stateful=False,
                use_flash_store_then_sign=False,
            ),
            2,
        )
        upsert(
            "b8_sign_sl",
            "Unpruned + BXMSS-8",
            "Sign stateless (SLH-DSA + self-verify)",
            f"{len(sl_b8.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=len(encode_animated_ur_parts(sl_b8.shrincs_sig, 200)),
            upstream_verified=verify_upstream(kg_b8.pubkey, sl_b8.shrincs_sig),
        )

        # 2. Baseline: Unpruned + UXMSS-7
        kg_u7, dt = _time_host_ms(
            lambda: native.keygen_shrincs_only(
                seed, POC_FXMSS_SHAPE_UNBALANCED, UXMSS_DEPTH, prune_top1=False
            ),
            3,
        )
        host_artifacts["kg_u7_pk"] = kg_u7.pubkey
        upsert(
            "u7_keygen",
            "Unpruned + UXMSS-7",
            "Keygen (pure)",
            "82B sk / 48B pk",
            host_ms=dt,
        )

        sf_u7_0, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_u7.seckey,
                msg,
                ctx=ctx,
                use_stateful=True,
                use_flash_store_then_sign=False,
                state_ctr=0,
            ),
            20,
        )
        upsert(
            "u7_sign_sf_0",
            "Unpruned + UXMSS-7",
            "Sign stateful ctr=0 (depth 1, uncached)",
            f"{len(sf_u7_0.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=len(encode_animated_ur_parts(sf_u7_0.shrincs_sig, 200)),
            upstream_verified=verify_upstream(kg_u7.pubkey, sf_u7_0.shrincs_sig),
        )

        sf_u7_7, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_u7.seckey,
                msg,
                ctx=ctx,
                use_stateful=True,
                use_flash_store_then_sign=False,
                state_ctr=7,
            ),
            20,
        )
        upsert(
            "u7_sign_sf_7",
            "Unpruned + UXMSS-7",
            "Sign stateful ctr=7 (depth 7, uncached)",
            f"{len(sf_u7_7.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=len(encode_animated_ur_parts(sf_u7_7.shrincs_sig, 200)),
            upstream_verified=verify_upstream(kg_u7.pubkey, sf_u7_7.shrincs_sig),
        )

        sl_u7, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_u7.seckey,
                msg,
                ctx=ctx,
                use_stateful=False,
                use_flash_store_then_sign=False,
            ),
            2,
        )
        upsert(
            "u7_sign_sl",
            "Unpruned + UXMSS-7",
            "Sign stateless (SLH-DSA + self-verify)",
            f"{len(sl_u7.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=len(encode_animated_ur_parts(sl_u7.shrincs_sig, 200)),
            upstream_verified=verify_upstream(kg_u7.pubkey, sl_u7.shrincs_sig),
        )

        # 3. Target: Pruned Top-1 (1 leftmost path, 9 subtree surrogates) + UXMSS-7
        kg_p7, dt = _time_host_ms(
            lambda: native.keygen_shrincs_only(
                seed, POC_FXMSS_SHAPE_UNBALANCED, UXMSS_DEPTH, prune_top1=True
            ),
            20,
        )
        host_artifacts["kg_p7_sk"] = kg_p7.seckey
        host_artifacts["kg_p7_pk"] = kg_p7.pubkey
        assert kg_p7.pubkey[:16] == kg_u7.pubkey[:16]  # same pk_seed
        assert kg_p7.pubkey[32:48] == kg_u7.pubkey[32:48]  # identical UXMSS-7 sf_root
        assert kg_p7.pubkey[16:32] != kg_u7.pubkey[16:32]  # pruned sl_root differs
        upsert(
            "p7_keygen",
            "Pruned Top-1 + UXMSS-7",
            "Keygen (1 leftmost path + 9 surrogates + UXMSS-7)",
            "82B sk / 48B pk",
            host_ms=dt,
        )

        # Sweep all 8 UXMSS-7 leaves on host C
        for ctr in range(UXMSS_DEPTH + 1):
            sig_c, dt_c = _time_host_ms(
                lambda c=ctr: native.sign_shrincs(
                    kg_p7.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=True,
                    use_flash_store_then_sign=False,
                    state_ctr=c,
                    prune_top1=True,
                ),
                20,
            )
            uv = verify_upstream(kg_p7.pubkey, sig_c.shrincs_sig)
            if uv is not None:
                assert (
                    uv is True
                ), f"upstream verify failed for pruned UXMSS-7 ctr={ctr}"
            uxmss7_all_leaves_host.append(
                {
                    "ctr": ctr,
                    "depth": 7 if ctr == 7 else ctr + 1,
                    "sig_bytes": len(sig_c.shrincs_sig),
                    "host_ms": round(dt_c, 4),
                    "ur_qr_parts": len(
                        encode_animated_ur_parts(sig_c.shrincs_sig, 200)
                    ),
                    "upstream_verified": uv,
                }
            )
            if ctr in (0, 3, 7):
                host_artifacts[f"p7_sf_{ctr}"] = sig_c.shrincs_sig
                depth_lbl = 7 if ctr == 7 else ctr + 1
                upsert(
                    f"p7_sign_sf_{ctr}",
                    "Pruned Top-1 + UXMSS-7",
                    f"Sign stateful ctr={ctr} (depth {depth_lbl}, uncached)",
                    f"{len(sig_c.shrincs_sig)} B",
                    host_ms=dt_c,
                    ur_qr_parts=len(encode_animated_ur_parts(sig_c.shrincs_sig, 200)),
                    upstream_verified=uv,
                )

        # Pruned stateless sign (grinds R until top-layer leaf 0)
        sl_p7, dt = _time_host_ms(
            lambda: native.sign_shrincs(
                kg_p7.seckey,
                msg,
                ctx=ctx,
                use_stateful=False,
                use_flash_store_then_sign=False,
                prune_top1=True,
            ),
            2,
        )
        host_artifacts["p7_sl_sig"] = sl_p7.shrincs_sig
        uv_sl_p7 = verify_upstream(kg_p7.pubkey, sl_p7.shrincs_sig)
        if uv_sl_p7 is not None:
            assert uv_sl_p7 is True, "upstream verify failed for pruned stateless sig!"
        upsert(
            "p7_sign_sl",
            "Pruned Top-1 + UXMSS-7",
            "Sign stateless (R-grind + 4 XMSS + pruned top layer)",
            f"{len(sl_p7.shrincs_sig)} B",
            host_ms=dt,
            ur_qr_parts=len(encode_animated_ur_parts(sl_p7.shrincs_sig, 200)),
            grind_trials=sl_p7.grind_trials,
            upstream_verified=uv_sl_p7,
        )

        # Sample R-grind trials across 16 distinct messages on Host C
        for idx in range(16):
            s_i = native.sign_shrincs(
                kg_p7.seckey,
                f"Krux SHRINCS pruned trial #{idx}".encode(),
                ctx=ctx,
                use_stateful=False,
                use_flash_store_then_sign=False,
                prune_top1=True,
            )
            grind_trials_16_msgs.append(s_i.grind_trials)

        # Normative verify on Host C (unmodified shrincs_verify)
        v_p7_0, dt = _time_host_ms(
            lambda: native.verify_shrincs(
                kg_p7.pubkey, msg, host_artifacts["p7_sf_0"], ctx=ctx
            ),
            200,
        )
        assert v_p7_0.valid is True
        upsert(
            "p7_verify_sf_0",
            "Pruned Top-1 + UXMSS-7",
            "Verify stateful ctr=0 (normative)",
            "bool (548 B)",
            host_ms=dt,
        )

        v_p7_7, dt = _time_host_ms(
            lambda: native.verify_shrincs(
                kg_p7.pubkey, msg, host_artifacts["p7_sf_7"], ctx=ctx
            ),
            200,
        )
        assert v_p7_7.valid is True
        upsert(
            "p7_verify_sf_7",
            "Pruned Top-1 + UXMSS-7",
            "Verify stateful ctr=7 (normative)",
            "bool (644 B)",
            host_ms=dt,
        )

        v_p7_sl, dt = _time_host_ms(
            lambda: native.verify_shrincs(
                kg_p7.pubkey, msg, host_artifacts["p7_sl_sig"], ctx=ctx
            ),
            50,
        )
        assert v_p7_sl.valid is True
        upsert(
            "p7_verify_sl",
            "Pruned Top-1 + UXMSS-7",
            "Verify stateless (normative)",
            "bool (5,777 B)",
            host_ms=dt,
        )

    if run_k210:
        with tempfile.TemporaryDirectory(prefix="k210_pruned_u7_") as td:
            emu = K210EmulatorBridge(state_sector_path=Path(td) / "state.bin")

            def _rec(
                key: str,
                profile: str,
                operation: str,
                output_bytes: str,
                res: Any,
                wall_s: float,
                ur_qr_parts: int | None = None,
                grind_trials: int | None = None,
                upstream_verified: bool | None = None,
            ) -> None:
                starts, comps = _parse_sha_stats(getattr(res, "sha256_stats", ""))
                upsert(
                    key,
                    profile,
                    operation,
                    output_bytes,
                    k210_minstret=res.minstret,
                    k210_sha_starts=starts,
                    k210_sha_compressions=comps,
                    renode_wall_s=wall_s,
                    ur_qr_parts=ur_qr_parts,
                    grind_trials=grind_trials,
                    upstream_verified=upstream_verified,
                )

            # 1. Baseline: Unpruned + BXMSS-8
            k_kg_b8, dt = _measure_k210(
                lambda: emu.keygen_shrincs_only(
                    seed, POC_FXMSS_SHAPE_BALANCED, POC_FXMSS_DEPTH, prune_top1=False
                )
            )
            if "kg_b8_pk" in host_artifacts:
                assert k_kg_b8.pubkey == host_artifacts["kg_b8_pk"]
            _rec(
                "b8_keygen",
                "Unpruned + BXMSS-8",
                "Keygen (pure)",
                "82B sk / 48B pk",
                k_kg_b8,
                dt,
            )

            k_sf_b8_c, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    k_kg_b8.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=True,
                    use_flash_store_then_sign=False,
                    state_ctr=0,
                    bxmss8_cache=k_kg_b8.bxmss8_cache,
                )
            )
            _rec(
                "b8_sign_sf_cached",
                "Unpruned + BXMSS-8",
                "Sign stateful ctr=0 (cached + self-verify)",
                f"{len(k_sf_b8_c.shrincs_sig)} B",
                k_sf_b8_c,
                dt,
                ur_qr_parts=len(encode_animated_ur_parts(k_sf_b8_c.shrincs_sig, 200)),
            )

            k_sf_b8_u, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    k_kg_b8.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=True,
                    use_flash_store_then_sign=False,
                    state_ctr=0,
                    bxmss8_cache=None,
                )
            )
            _rec(
                "b8_sign_sf_uncached",
                "Unpruned + BXMSS-8",
                "Sign stateful ctr=0 (uncached + self-verify)",
                f"{len(k_sf_b8_u.shrincs_sig)} B",
                k_sf_b8_u,
                dt,
                ur_qr_parts=len(encode_animated_ur_parts(k_sf_b8_u.shrincs_sig, 200)),
            )

            k_sl_b8, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    k_kg_b8.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=False,
                    use_flash_store_then_sign=False,
                )
            )
            _rec(
                "b8_sign_sl",
                "Unpruned + BXMSS-8",
                "Sign stateless (SLH-DSA + self-verify)",
                f"{len(k_sl_b8.shrincs_sig)} B",
                k_sl_b8,
                dt,
                ur_qr_parts=len(encode_animated_ur_parts(k_sl_b8.shrincs_sig, 200)),
            )

            # 2. Baseline: Unpruned + UXMSS-7
            k_kg_u7, dt = _measure_k210(
                lambda: emu.keygen_shrincs_only(
                    seed, POC_FXMSS_SHAPE_UNBALANCED, UXMSS_DEPTH, prune_top1=False
                )
            )
            if "kg_u7_pk" in host_artifacts:
                assert k_kg_u7.pubkey == host_artifacts["kg_u7_pk"]
            _rec(
                "u7_keygen",
                "Unpruned + UXMSS-7",
                "Keygen (pure)",
                "82B sk / 48B pk",
                k_kg_u7,
                dt,
            )

            k_sf_u7_0, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    k_kg_u7.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=True,
                    use_flash_store_then_sign=False,
                    state_ctr=0,
                )
            )
            _rec(
                "u7_sign_sf_0",
                "Unpruned + UXMSS-7",
                "Sign stateful ctr=0 (depth 1, uncached)",
                f"{len(k_sf_u7_0.shrincs_sig)} B",
                k_sf_u7_0,
                dt,
                ur_qr_parts=len(encode_animated_ur_parts(k_sf_u7_0.shrincs_sig, 200)),
            )

            k_sf_u7_7, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    k_kg_u7.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=True,
                    use_flash_store_then_sign=False,
                    state_ctr=7,
                )
            )
            _rec(
                "u7_sign_sf_7",
                "Unpruned + UXMSS-7",
                "Sign stateful ctr=7 (depth 7, uncached)",
                f"{len(k_sf_u7_7.shrincs_sig)} B",
                k_sf_u7_7,
                dt,
                ur_qr_parts=len(encode_animated_ur_parts(k_sf_u7_7.shrincs_sig, 200)),
            )

            k_sl_u7, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    k_kg_u7.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=False,
                    use_flash_store_then_sign=False,
                )
            )
            _rec(
                "u7_sign_sl",
                "Unpruned + UXMSS-7",
                "Sign stateless (SLH-DSA + self-verify)",
                f"{len(k_sl_u7.shrincs_sig)} B",
                k_sl_u7,
                dt,
                ur_qr_parts=len(encode_animated_ur_parts(k_sl_u7.shrincs_sig, 200)),
            )

            # 3. Target: Pruned Top-1 + UXMSS-7
            k_kg_p7, dt = _measure_k210(
                lambda: emu.keygen_shrincs_only(
                    seed, POC_FXMSS_SHAPE_UNBALANCED, UXMSS_DEPTH, prune_top1=True
                )
            )
            if "kg_p7_pk" in host_artifacts:
                assert (
                    k_kg_p7.pubkey == host_artifacts["kg_p7_pk"]
                ), "K210/Host pruned pubkey mismatch!"
                assert (
                    k_kg_p7.seckey == host_artifacts["kg_p7_sk"]
                ), "K210/Host pruned seckey mismatch!"
            _rec(
                "p7_keygen",
                "Pruned Top-1 + UXMSS-7",
                "Keygen (1 leftmost path + 9 surrogates + UXMSS-7)",
                "82B sk / 48B pk",
                k_kg_p7,
                dt,
            )

            k_p7_sigs: dict[int, bytes] = {}
            for ctr in (0, 3, 7):
                k_sf, dt = _measure_k210(
                    lambda c=ctr: emu.sign_shrincs(
                        k_kg_p7.seckey,
                        msg,
                        ctx=ctx,
                        use_stateful=True,
                        use_flash_store_then_sign=False,
                        state_ctr=c,
                        prune_top1=True,
                    )
                )
                assert k_sf.self_verified is True
                if f"p7_sf_{ctr}" in host_artifacts:
                    assert (
                        k_sf.shrincs_sig == host_artifacts[f"p7_sf_{ctr}"]
                    ), f"K210/Host SF ctr={ctr} mismatch!"
                k_p7_sigs[ctr] = k_sf.shrincs_sig
                depth_lbl = 7 if ctr == 7 else ctr + 1
                _rec(
                    f"p7_sign_sf_{ctr}",
                    "Pruned Top-1 + UXMSS-7",
                    f"Sign stateful ctr={ctr} (depth {depth_lbl}, uncached)",
                    f"{len(k_sf.shrincs_sig)} B",
                    k_sf,
                    dt,
                    ur_qr_parts=len(encode_animated_ur_parts(k_sf.shrincs_sig, 200)),
                    upstream_verified=verify_upstream(k_kg_p7.pubkey, k_sf.shrincs_sig),
                )

            k_sl_p7, dt = _measure_k210(
                lambda: emu.sign_shrincs(
                    k_kg_p7.seckey,
                    msg,
                    ctx=ctx,
                    use_stateful=False,
                    use_flash_store_then_sign=False,
                    prune_top1=True,
                )
            )
            assert k_sl_p7.self_verified is True
            if "p7_sl_sig" in host_artifacts:
                assert (
                    k_sl_p7.shrincs_sig == host_artifacts["p7_sl_sig"]
                ), "K210/Host pruned SL sig mismatch!"
            uv_k_sl = verify_upstream(k_kg_p7.pubkey, k_sl_p7.shrincs_sig)
            if uv_k_sl is not None:
                assert uv_k_sl is True
            _rec(
                "p7_sign_sl",
                "Pruned Top-1 + UXMSS-7",
                "Sign stateless (R-grind + 4 XMSS + pruned top layer)",
                f"{len(k_sl_p7.shrincs_sig)} B",
                k_sl_p7,
                dt,
                ur_qr_parts=len(encode_animated_ur_parts(k_sl_p7.shrincs_sig, 200)),
                grind_trials=k_sl_p7.grind_trials,
                upstream_verified=uv_k_sl,
            )

            # Normative verify on K210 RV64
            kv0, dt = _measure_k210(
                lambda: emu.verify_shrincs(k_kg_p7.pubkey, msg, k_p7_sigs[0], ctx=ctx)
            )
            assert kv0.valid is True
            _rec(
                "p7_verify_sf_0",
                "Pruned Top-1 + UXMSS-7",
                "Verify stateful ctr=0 (normative)",
                "bool (548 B)",
                kv0,
                dt,
            )

            kv7, dt = _measure_k210(
                lambda: emu.verify_shrincs(k_kg_p7.pubkey, msg, k_p7_sigs[7], ctx=ctx)
            )
            assert kv7.valid is True
            _rec(
                "p7_verify_sf_7",
                "Pruned Top-1 + UXMSS-7",
                "Verify stateful ctr=7 (normative)",
                "bool (644 B)",
                kv7,
                dt,
            )

            kvsl, dt = _measure_k210(
                lambda: emu.verify_shrincs(
                    k_kg_p7.pubkey, msg, k_sl_p7.shrincs_sig, ctx=ctx
                )
            )
            assert kvsl.valid is True
            _rec(
                "p7_verify_sl",
                "Pruned Top-1 + UXMSS-7",
                "Verify stateless (normative)",
                "bool (5,777 B)",
                kvsl,
                dt,
            )

    ordered = [rows_by_key[k] for k in order]
    r_b8_kg = rows_by_key.get("b8_keygen")
    r_u7_kg = rows_by_key.get("u7_keygen")
    r_p7_kg = rows_by_key.get("p7_keygen")
    r_b8_sl = rows_by_key.get("b8_sign_sl")
    r_p7_sl = rows_by_key.get("p7_sign_sl")

    speedups = {
        "keygen_host_speedup_vs_bxmss8": _ratio(
            r_b8_kg.host_ms if r_b8_kg else None, r_p7_kg.host_ms if r_p7_kg else None
        ),
        "keygen_k210_minstret_speedup_vs_bxmss8": _ratio(
            r_b8_kg.k210_minstret if r_b8_kg else None,
            r_p7_kg.k210_minstret if r_p7_kg else None,
        ),
        "keygen_sha_compressions_speedup_vs_bxmss8": _ratio(
            r_b8_kg.k210_sha_compressions if r_b8_kg else None,
            r_p7_kg.k210_sha_compressions if r_p7_kg else None,
        ),
        "keygen_k210_minstret_speedup_vs_unpruned_uxmss7": _ratio(
            r_u7_kg.k210_minstret if r_u7_kg else None,
            r_p7_kg.k210_minstret if r_p7_kg else None,
        ),
        "keygen_sha_compressions_speedup_vs_unpruned_uxmss7": _ratio(
            r_u7_kg.k210_sha_compressions if r_u7_kg else None,
            r_p7_kg.k210_sha_compressions if r_p7_kg else None,
        ),
        "stateless_sign_k210_minstret_speedup_vs_unpruned": _ratio(
            r_b8_sl.k210_minstret if r_b8_sl else None,
            r_p7_sl.k210_minstret if r_p7_sl else None,
        ),
        "stateless_sign_sha_compressions_speedup_vs_unpruned": _ratio(
            r_b8_sl.k210_sha_compressions if r_b8_sl else None,
            r_p7_sl.k210_sha_compressions if r_p7_sl else None,
        ),
    }

    return {
        "mode": mode,
        "upstream_ref_loaded": upstream is not None,
        "timing_claim_allowed": False,
        "physical_k210_wall_time": "not_measured",
        "speedups": speedups,
        "uxmss7_all_leaves_host": uxmss7_all_leaves_host,
        "grind_trials_16_msgs": {
            "samples": grind_trials_16_msgs,
            "mean": (
                round(sum(grind_trials_16_msgs) / len(grind_trials_16_msgs), 1)
                if grind_trials_16_msgs
                else None
            ),
            "min": min(grind_trials_16_msgs) if grind_trials_16_msgs else None,
            "max": max(grind_trials_16_msgs) if grind_trials_16_msgs else None,
        },
        "rows": [asdict(r) for r in ordered],
    }


def _fmt_ms(v: float | None) -> str:
    return "-" if v is None else f"{v:.3f} ms"


def _fmt_int(v: int | None) -> str:
    return "-" if v is None else f"{v:,d}"


def _fmt_sec(v: float | None) -> str:
    return "-" if v is None else f"{v:.2f} s"


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        "## Hypertree Pruning (1 Leftmost Path, 9 Subtree Surrogates) + UXMSS-7 Benchmark",
        "",
        "| Profile | Operation | Output | Host C | K210 RV64 minstret | K210Sha256 starts | SHA-256 compressions | Renode Wall | Notes |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in report["rows"]:
        notes = []
        if r["ur_qr_parts"] is not None:
            notes.append(f"uUR={r['ur_qr_parts']}p")
        if r["grind_trials"] is not None:
            notes.append(f"grind={r['grind_trials']}")
        if r["upstream_verified"] is True:
            notes.append("ref-verify=OK")
        lines.append(
            f"| {r['profile']} | {r['operation']} | {r['output_bytes']} "
            f"| {_fmt_ms(r['host_ms'])} | {_fmt_int(r['k210_minstret'])} "
            f"| {_fmt_int(r['k210_sha_starts'])} | {_fmt_int(r['k210_sha_compressions'])} "
            f"| {_fmt_sec(r['renode_wall_s'])} | {', '.join(notes) or '-'} |"
        )

    sp = report["speedups"]
    lines.extend(
        [
            "",
            "### Key Speedups (Pruned Top-1 + UXMSS-7)",
            f"- Keygen vs Unpruned BXMSS-8: Host `{sp['keygen_host_speedup_vs_bxmss8']}x`, K210 minstret `{sp['keygen_k210_minstret_speedup_vs_bxmss8']}x`, SHA-256 compressions `{sp['keygen_sha_compressions_speedup_vs_bxmss8']}x`",
            f"- Keygen vs Unpruned UXMSS-7: K210 minstret `{sp['keygen_k210_minstret_speedup_vs_unpruned_uxmss7']}x`, SHA-256 compressions `{sp['keygen_sha_compressions_speedup_vs_unpruned_uxmss7']}x`",
            f"- Stateless sign vs Unpruned: K210 minstret `{sp['stateless_sign_k210_minstret_speedup_vs_unpruned']}x`, SHA-256 compressions `{sp['stateless_sign_sha_compressions_speedup_vs_unpruned']}x`",
        ]
    )

    if report["uxmss7_all_leaves_host"]:
        lines.extend(
            [
                "",
                "### UXMSS-7 All 8 Stateful Leaves (Host C, Uncached)",
                "",
                "| state_ctr | Leaf Depth | Sig Size | uUR QR Parts | Host C | Upstream Verify |",
                "|---:|---:|---:|---:|---:|---|",
            ]
        )
        for lf in report["uxmss7_all_leaves_host"]:
            lines.append(
                f"| {lf['ctr']} | {lf['depth']} | {lf['sig_bytes']} B | {lf['ur_qr_parts']} "
                f"| {lf['host_ms']:.3f} ms | {lf['upstream_verified']} |"
            )

    gt = report["grind_trials_16_msgs"]
    if gt["samples"]:
        lines.append("")
        lines.append(
            f"R-grind trials across 16 messages (9-bit top-layer leaf 0 target, theoretical mean 512): "
            f"mean={gt['mean']}, min={gt['min']}, max={gt['max']}, samples={gt['samples']}"
        )

    lines.append("")
    lines.append(
        "Fidelity note: Host C timings are host CPU measurements; K210 RV64 minstret and "
        "K210Sha256 MMIO counts are exact within Renode; physical K210 silicon wall-clock "
        "seconds remain not_measured (timing_claim_allowed=false) until WP6 calibration."
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark Pruned Top-1 + UXMSS-7")
    parser.add_argument("--mode", choices=("all", "host", "k210"), default="all")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)
    report = run_experiment(mode=args.mode)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print(format_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
