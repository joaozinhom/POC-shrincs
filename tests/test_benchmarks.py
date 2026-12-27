import importlib.util
import json
from pathlib import Path
import sys
import tomllib

from shrincs_poc.device_bridge import (
    K210EmulatorBridge,
    NativeCBridge,
    POC_FXMSS_DEPTH,
    POC_FXMSS_SHAPE_BALANCED,
)

ROOT = Path(__file__).resolve().parents[1]
BENCH_SCRIPT = ROOT / "emulator/benchmarks/run_benchmarks.py"


def _load_bench_module():
    spec = importlib.util.spec_from_file_location(
        "shrincs_run_benchmarks", BENCH_SCRIPT
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_pyproject_declares_poe_benchmark_tasks():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    tasks = data["tool"]["poe"]["tasks"]
    for name in ("bench", "bench-shrincs", "bench-host", "bench-k210"):
        assert name in tasks, f"missing Poe task: {name}"
        assert "run_benchmarks.py" in tasks[name]


def test_pure_shrincs_and_standalone_p521_parity_between_k210_and_host_c(tmp_path):
    emu = K210EmulatorBridge(state_sector_path=tmp_path / "state.bin")
    native = NativeCBridge()
    seed = bytes(range(48))
    msg = b"standalone pure SHRINCS and P-521 parity test"

    # Pure SHRINCS keygen (no P-521) matches hybrid keygen SHRINCS keys byte-for-byte
    emu_pure = emu.keygen_shrincs_only(seed, POC_FXMSS_SHAPE_BALANCED, POC_FXMSS_DEPTH)
    nat_pure = native.keygen_shrincs_only(
        seed, POC_FXMSS_SHAPE_BALANCED, POC_FXMSS_DEPTH
    )
    assert emu_pure.seckey == nat_pure.seckey
    assert emu_pure.pubkey == nat_pure.pubkey
    assert emu_pure.bxmss8_cache == nat_pure.bxmss8_cache
    assert emu_pure.sl_top_cache is not None
    assert emu_pure.sl_top_cache == nat_pure.sl_top_cache
    assert len(emu_pure.sl_top_cache) == 1023 * 16
    assert emu_pure.p521_priv == b"" and nat_pure.p521_priv == b""
    assert emu_pure.p521_pub == b"" and nat_pure.p521_pub == b""
    assert emu_pure.minstret > 0

    # Standalone P-521 keygen, sign, verify match byte-for-byte on K210 RV64 and host C
    emu_p5 = emu.p521_keygen(seed)
    nat_p5 = native.p521_keygen(seed)
    assert emu_p5.p521_priv == nat_p5.p521_priv
    assert emu_p5.p521_pub == nat_p5.p521_pub
    assert emu_p5.minstret > 0

    emu_sig = emu.p521_sign(emu_p5.p521_priv, msg)
    nat_sig = native.p521_sign(nat_p5.p521_priv, msg)
    assert emu_sig.p521_sig == nat_sig.p521_sig
    assert len(emu_sig.p521_sig) == 132
    assert emu_sig.minstret > 0

    assert emu.p521_verify(emu_p5.p521_pub, msg, emu_sig.p521_sig).valid is True
    assert emu.p521_verify(emu_p5.p521_pub, msg + b"!", emu_sig.p521_sig).valid is False
    assert native.p521_verify(nat_p5.p521_pub, msg, nat_sig.p521_sig).valid is True
    assert (
        native.p521_verify(nat_p5.p521_pub, msg + b"!", nat_sig.p521_sig).valid is False
    )


def test_benchmark_runner_host_all_and_pure_shrincs_scopes(tmp_path, capsys):
    bench = _load_bench_module()

    # 1. Host full scope via CLI + JSON output
    json_out = tmp_path / "bench_host.json"
    rc = bench.main(["--mode", "host", "--scope", "all", "--json-out", str(json_out)])
    assert rc == 0
    stdout = capsys.readouterr().out
    assert (
        "Pure SHRINCS (No P-521): Stateful (BXMSS-8) vs Stateless (SLH-DSA)" in stdout
    )
    assert "## Consolidated Benchmark Table" in stdout
    assert "timing_claim_allowed=false" in stdout

    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["timing_claim_allowed"] is False
    assert report["physical_k210_wall_time"] == "not_measured"
    rows = {r["key"]: r for r in report["rows"]}
    expected_keys = {
        "hkdf_seed",
        "shrincs_keygen_pure",
        "shrincs_derive_pk",
        "shrincs_build_sl_cache",
        "shrincs_sign_sf_cached",
        "shrincs_sign_sf_uncached",
        "shrincs_sign_sl_cached",
        "shrincs_sign_sl",
        "shrincs_verify_sf",
        "shrincs_verify_sl",
        "p521_keygen",
        "p521_derive_pk",
        "p521_sign",
        "p521_verify",
        "hybrid_keygen",
        "hybrid_sign_sf",
        "hybrid_sign_sl",
        "hybrid_verify_sf",
        "hybrid_verify_sl",
        "kef_enc_1k",
        "kef_dec_1k",
    }
    assert set(rows) == expected_keys
    for r in rows.values():
        assert r["host_ms"] is not None and r["host_ms"] > 0

    assert (
        rows["shrincs_sign_sf_cached"]["host_ms"]
        < rows["shrincs_sign_sf_uncached"]["host_ms"]
        < rows["shrincs_sign_sl_cached"]["host_ms"]
        < rows["shrincs_sign_sl"]["host_ms"]
    )
    assert rows["shrincs_verify_sf"]["host_ms"] < rows["shrincs_verify_sl"]["host_ms"]
    assert (
        rows["shrincs_sign_sf_cached"]["ur_qr_parts"]
        < rows["shrincs_sign_sl"]["ur_qr_parts"]
    )
    cmp = report["stateful_vs_stateless"]
    assert cmp["signature_bytes"] == {"stateful_bxmss8": 660, "stateless_slh_dsa": 5777}
    assert cmp["signature_size_ratio"] == 8.75

    # 2. Pure SHRINCS scope excludes P-521, Hybrid, and KEF/HKDF rows
    pure_report = bench.run_benchmark_suite(mode="host", scope="pure-shrincs")
    pure_keys = {r["key"] for r in pure_report["rows"]}
    assert pure_keys == {
        "shrincs_keygen_pure",
        "shrincs_derive_pk",
        "shrincs_build_sl_cache",
        "shrincs_sign_sf_cached",
        "shrincs_sign_sf_uncached",
        "shrincs_sign_sl_cached",
        "shrincs_sign_sl",
        "shrincs_verify_sf",
        "shrincs_verify_sl",
    }
    assert all(r["category"] == "Pure SHRINCS" for r in pure_report["rows"])


def test_benchmark_runner_k210_pure_shrincs_stateful_vs_stateless(tmp_path, capsys):
    bench = _load_bench_module()
    json_out = tmp_path / "bench_k210_pure.json"

    rc = bench.main(
        ["--mode", "k210", "--scope", "pure-shrincs", "--json-out", str(json_out)]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert (
        "Pure SHRINCS (No P-521): Stateful (BXMSS-8) vs Stateless (SLH-DSA)" in stdout
    )

    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["timing_claim_allowed"] is False
    rows = {r["key"]: r for r in report["rows"]}
    assert set(rows) == {
        "shrincs_keygen_pure",
        "shrincs_derive_pk",
        "shrincs_build_sl_cache",
        "shrincs_sign_sf_cached",
        "shrincs_sign_sf_uncached",
        "shrincs_sign_sl_cached",
        "shrincs_sign_sl",
        "shrincs_verify_sf",
        "shrincs_verify_sl",
    }
    assert (
        rows["shrincs_sign_sf_cached"]["k210_minstret"]
        < rows["shrincs_sign_sf_uncached"]["k210_minstret"]
        < rows["shrincs_sign_sl_cached"]["k210_minstret"]
        < rows["shrincs_sign_sl"]["k210_minstret"]
    )
    assert (
        rows["shrincs_sign_sf_cached"]["k210_sha_compressions"]
        < rows["shrincs_sign_sf_uncached"]["k210_sha_compressions"]
        < rows["shrincs_sign_sl_cached"]["k210_sha_compressions"]
        < rows["shrincs_sign_sl"]["k210_sha_compressions"]
    )
    assert (
        rows["shrincs_verify_sf"]["k210_minstret"]
        < rows["shrincs_verify_sl"]["k210_minstret"]
    )
    assert rows["shrincs_derive_pk"]["k210_sha_compressions"] == 1
    assert (
        report["stateful_vs_stateless"]["k210_minstret_ratio_sl_over_sf_cached"] > 1000
    )
