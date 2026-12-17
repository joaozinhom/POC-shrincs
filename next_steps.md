# Next Steps

Source: the Delving Bitcoin draft "SHRINCS Krux K210" (Obsidian, read-only reference, "Next steps" section) plus the findings carried over from the former audit. Every audit finding that is still open is listed below, so the audit file is no longer needed.

## Done

**Batch 1**
- `firmware/build.sh`: firmware ceiling aligned to the Kboot limit (`0x300000`).
- `firmware/modshrincs/modshrincs.c`: `raise_shrincs_error` uses `nlr_raise(mp_obj_new_exception_msg_varg(...))` (MicroPython v1.11).
- `firmware/py/shrincs_hw/storage.py`:
  - read-back verify after every slot write (raises `OSError` before any signature is released);
  - a corrupted slot is treated as compromised state, so `load_state` returns `None` (stateless-only) instead of falling back to the older slot;
  - `init_state` for a fresh key heals a corrupted slot;
  - `KEF_DEFAULT_ITERATIONS` raised from 10,000 to 100,000.

**Batch 1b**
- Backup IV: `os.urandom` removed. The IV comes from a fresh camera entropy frame, a persisted monotonic backup counter and ticks (`derive_iv12`, `next_backup_counter`). It raises on missing or weak entropy.
- `create_key` rejects identical camera frames.

Verified by host tests only. The `modshrincs.c` change and the backup camera capture still need a build and check on the Yahboom (NixOS build).

Known limitation, documented only: flash or SD dump and restore rollback has no software fix on the K210.

## Pending from Batch 1

1. Per-key KEF salt/ID instead of the static `KEF_DEFAULT_ID`.
2. `load_key()` must validate `sf_structure` and recompute `sl_root`/`sf_root` (BIP MUST). Needs a new `modshrincs` binding or a keygen call from the seed. This also populates the BXMSS-8 cache.
3. Overwrite secret buffers on `ShrincsSession.clear()` where possible (Python `bytes` are immutable, so consider `bytearray`).

## Phase A: Measure on the Yahboom

4. Capture `mcycle` per operation with `hw_probe.c` and feed the calibration tool, so the emulator estimates get calibrated error bounds. Currently `uncalibrated_no_hardware_data`.
5. Switch `modshrincs.c` (lines ~72 and ~113) from `sha256_init()` to `sha256_quick_init()`. Benchmark per operation (`F`, `H`, `T`) against software SHA-256 with a cached `pk_seed || 0x00*48` midstate. Confirm or refute the ~4.2 s keygen `usleep(10)` hypothesis.
6. End to end test of a 5,777 B stateless signature on the Yahboom: SD export and animated `uUR` QR (29 frames at 200 B), then `Verify QR`. Check decoder limits and GC pressure. Also measure stateless signing wall-clock on the board.

## Phase B: Configurable profiles and pruning

7. Add a modular configuration layer, in both the emulator POC and the K210 firmware, for tree shape (BXMSS vs UXMSS), depth, public cache and pruning profile. This enables a wider benchmark matrix, and later other boards.
8. Run the pruned top-1 + UXMSS-7 profile on the Yahboom and compare against the emulator estimates.
9. Define how the pruning policy is encoded in the backup so the exact public key regenerates from the 48 B seed. `sf_structure` in the 82 B secret key only describes the stateful tree.
10. Decide on caching the layer-4 XMSS tree (~16 KiB) and the BXMSS-8 public cache lifecycle (authenticate against `sf_root`).

## Phase C: Dual-core

11. Test the second K210 core. Two options: software midstate on both cores, or one core on HW SHA plus one in software, because the HW SHA unit is a single shared peripheral.

## Phase D: State portability experiment

12. Prototype state stored on the SD card, encrypted with KEF v20, to explore device binding, a monotonic check, or a mandatory skip-ahead on restore. Encryption alone does not prevent rollback. Keep this research-only and stateless-by-default on restore.

## Phase E: Robustness and conformance

13. `_boot.py`: show the error on screen before `machine.reset()`, and restore the experimental warning screen.
14. `shrincs.verify`: return `False` instead of raising `ValueError` for bad pubkey/ctx.
15. `shrincs_progress_trampoline`: log the exception and disable the callback after the first failure.
16. C core: align the BXMSS depth limit (20 vs 64), fail early in `shrincs_sign`, and fix the hardcoded `"SF_BXMSS8"` label.
17. `kef_raw.c` `ghash_mul`: zero `z` and `v` on the stack.
18. Feed the watchdog inside `p521_sign` and `p521_verify` scalar multiplications.
19. Stateless signing: real `opt_rand` (hedged mode) and redundant recomputation of intermediate XMSS roots against fault attacks (BIP MUST for glitch-prone hardware). Needs a design decision.
20. Remaining optimizations after measuring: remove redundancies in `hypertree_sign`, `fors_sign_and_pk` and `hash_grind`; lazy imports in `app.py`; slimmer `Dockerfile`; P-521 Shamir/Montgomery.

## Documentation / upstream only

- RPC emulator persistence divergence (single sector, FNV-1a checksum, no A/B): document it.
- Constant-time P-521 and the unlocked HW SHA peripheral: keep as documented risks (hybrid is experimental, single-threaded Yahboom).
- Internal BIP inconsistencies (`2**32` vs `2**64` index docstring, `docs/state.md` vs `SHRINCS.md` on leaf reuse) and the draft's open questions (hardware monotonic counter, official test vectors, pruning encoding, HW SHA vs midstate on silicon, state backup rule): raise on Delving.

## Open decisions

1. Do fault-attack countermeasures (19) and the 16 KiB cache (10) go in now or after hardware measurements?
2. Is the Yahboom available to run Phase A?
