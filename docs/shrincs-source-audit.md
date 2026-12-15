# SHRINCS implementation source audit

## Scope and finding

This audit separates the supplied security-analysis draft from the normative protocol implementation source and the Bitcoin benchmark proposal. The local paper is a 131-page research draft dated November 18, 2026. Its own first pages label it “Proposal for discussion — not a specification. Not audited; not for deployment.” It must not be used by itself as a production specification or security assurance.

The governing algorithm source for an implementation is the SHRINCS BIP draft plus its reference implementation. The paper's parameters and cost models are useful research context, but its illustrative BXMSS-20 example (854-byte stateful signature, 262 tweakable-hash calls at depth 20) represents a million-leaf tree that requires about 32 MiB if fully cached; it is not appropriate for K210 RAM. The BIP draft and benchmark expose stateful tree structure as a key-generation choice: UXMSS depth 255 permits 256 signatures, with 548-to-4,619-byte signatures; BXMSS depth 8 has the same 256-signature budget and constant 660-byte signatures. The benchmark reports the tree-in-memory vs rebuilt tradeoff, but it does not select depth 8 as a normative/default profile. Do not treat BXMSS-20 as a firmware default.

## Exact local paper and upstream comparison

Requested file: `../Downloads/SHRINCS-Security-Analysis.pdf`.

- Size: 1,968,918 bytes.
- SHA-256, computed by running `shasum` in Alacritty: `3ca0b8632197e0dcf1d180ae31c595f9064e74f9ae6e999cd5d68fcfb2ba4138`.
- The byte-identical download from `SHRINCS/Security-Analysis` `main` was fetched into scratch and hashed to the same SHA-256; macOS `cmp` couldn't read the protected Downloads source path, so equality of local and fetched source is established by matching size/hash, not by `cmp`.
- The PDF is byte-for-byte identical by size and SHA-256 to `SHRINCS/Security-Analysis` commit `ef5230361221be1e97eb795f908719cf6c61ea98` (Nov. 19, 2026, “mainly wording and clarifications”). The initial Nov. 18 upload at `ab7a43504f793760d62cff51446b4ba6ba535ed5` differs (1,961,423 bytes; SHA-256 `648ea0477684306f2417eafe44020f553b31c0a4636d1a3220f2dacf3e3f1a21`).

## Normative source pins

**Active POC pin (approved 2026-12-14):** migrated to the newest local `shrincs-bip` checkout (`/Users/joaorosa/shrincs-bip`):

| File | Bytes | SHA-256 |
|---|---:|---|
| `SHRINCS.md` | 181,447 | `6f2c26c31a21a8527ecec1ea47a0947054ca9b8eb1d365db68a89cb58a1a3df3` |
| `impl/shrincs.py` | 74,789 | `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020` |
| `docs/state.md` | 13,297 | `bc3e2da0e97c83e34f27ecd639478bf215a1a7f698034f62cd8d0a90e1eeb641` |

Verified deltas in `37fd6d8a...` vs the earlier Dec. 7 baseline (`f6ec72bc`): explicit `Result`/`Err` error dataclasses (`InvalidFxmssStructure`, `WotsCGrindExhausted`, `ContextTooLong`), strict rejection of `tree_depth == 0` in `shrincs_keygen` and `shrincs_sign`, `BXMSS_MAX_DEPTH = 64`, `FXMSS_INDEX_BITS = 64`, `WotsCPrf` packing `(tree_shape << 24) + (tree_depth << 16)` in `word1`, and `H_grind` hashing 116 bytes. All 12 ADRS type flags (`0..6, 16..18, 21, 22`) and `shrincs_f` 102-byte input format match `src/shrincs_core/primitives.c`.

**Superseded historical baseline** (commit `f6ec72bce4835a4b881a759c464c34c1aeb6d7a8`, Dec. 7, 2026):

| File | Bytes | SHA-256 |
|---|---:|---|
| `SHRINCS.md` | 170,521 | `f71449de33e9a60209f363772d8cc90c1d027c0e3e429f16d47d2fab265f8e82` |
| `impl/shrincs.py` | 71,077 | `b633a58f63d1799f6494209c64a6dea17445df847543540f632dffcf97d7d3dc` |
| `docs/state.md` | 13,281 | `c7dc3dd9c56e0080dfbaf23ea7d28505a016b022e1016f3fc9da47c8f67c265f` |

Reference and state-guide headers warn the implementation provides no real state management, does not erase/protect secrets, and is demonstration-only. All POC workarounds and non-production limits are tracked in `docs/process.md`.

## SHRINCS construction and format

One key combines two independent signature paths with public key `PK = PK.seed || PK.sl || PK.sf` (48 bytes): `PK.seed` is 16 bytes, `PK.sl` the 16-byte stateless hypertree root, and `PK.sf` the 16-byte stateful FXMSS root. Secret key is 82 bytes: three 16-byte seeds/PRF values, the 16-byte stateless root, two bytes of FXMSS shape/depth, and the 16-byte stateful root. Restore derives keys again from the 48-byte seed and structure, but state becomes unknown, so restore is stateless-only.

The stateful path is FXMSS with WOTS+C: 32 chains, Winternitz base 16 (15 steps per chain), 16-bit grinding counter, constant digit sum 240, SHA-256 outputs truncated to 16 bytes, 22-byte addresses. Tree shapes: UXMSS is unbalanced, depth at most 255, at most 256 leaves; BXMSS balanced, depth at most 64, at most 2^depth leaves. Selection is part of the secret key. Stateful signature indicator is the leaf height 0..254; layout is indicator || R(16) || encoded index || 2-byte grinding counter || 32 WOTS+C values (512 bytes) || authentication path. UXMSS depth-255 signatures range from 548 to 4,619 bytes. BXMSS depth D signatures are `531 + ceil(min(D,64)/8) + 16D` bytes: D=20 yields 854 bytes. Exact length is determined by the indicator/depth. Verify recomputes WOTS+C, rejects invalid sum/counter/index/length, reconstructs the FXMSS root and checks `PK.sf`.

Stateful message binding is `0x00 || len(ctx)[1] || ctx || PK.sl || message` in the stateful message digest, bound with R, PK.seed, PK.sf, and the leaf address. The signer must reserve and durably commit the incremented state before hashing/signing; a crash may burn a leaf. Duplicate counter for distinct messages is a critical failure. State loss/import/restore means no stateful signing. Ordinary filesystem/SD/RAM/backup is not a suitable primary rollback-resistant state store. Core tests/benchmarks can exercise explicit in-memory counters, but this repository has no production state backend.

The stateless path is SLH-DSA-SHA2 using non-standard SHRINCS parameters: n=128 bits (16 bytes), WOTS-TW w=16, 35 chains, d=5 layers, height 9 each, total hypertree height 45, FORS k=10 trees of height a=13, digest 192 bits (24 bytes), signature body 5,776 bytes. SHRINCS stateless signature prepends indicator 255 for total 5,777 bytes. Stateless signing signs `PK.sf || message` under `ctx`, using the SLH secret values and `PK.sl`; verify checks the recovered root against `PK.sl`. The analysis describes a budget of 2^40 signatures; its PDF text extraction flattens the superscript and can render this as “240”, which must not be read as 240 signatures.

The paper's Table 1 also fixes WOTS+C lsf=32, target sum=240, grinding c=16, WOTS-TW l1=32/l2=3, and hsf=255. All SHA-256 tweakable-hash/PRF outputs truncate to the first 16 bytes. Reviewed paper sections: parameter table on PDF page 6; construction/serialization/state algorithms in Section 3 (PDF pages 25–28); building blocks in Section 2; stateful FXMSS and WOTS+C in Sections 2.4–2.5; stateless SLH-DSA in Section 2.7. I did not audit Sections 4–6 (security proof) line by line; claims there include a conjectured collection-oracle assumption and should not be summarized as an established security bound.

## P-521 / hybrid proposal

The linked Delving Bitcoin thread, “Design for a Bitcoin cryptography upgrade,” post 9507 (Dec. 7, edited Dec. 8, 2026), is a high-level proposal, not a normative signature encoding/spec. It proposes PQC leaves with SHRINCS, hybrid SHRINCS+P-521, or hybrid SHRINCS+P-521+secp256k1. ECC leaves separately permit P-521 or P-521+secp256k1. The SHRINCS BIP explicitly says it does not define a dedicated hybrid, but describes the basic black-box composition: pair the two public keys, concatenate the signatures, and require both component verifications. That conceptual description does not specify proposal-level P-521 key derivation, Bitcoin digest/transcript, serialization, or script validation. The benchmark measures ECDSA as a comparison convention because the proposal has not selected an algorithm; a separate ESP32-P4 prototype measures BIP340-style Schnorr over P-521, which is not standardized. Neither is a normative proposal choice. Do not label one specific P-521/hybrid implementation proposal-compatible until those details are pinned.

The benchmark source pins at commit `20defdc67769d77182d1e2d9d6d59d7f387055b5`, `op_ecc.c` SHA-256 `c6d6addc2337daaee35cccdc192603917a04d8c2b5d168471754d3d7365ef6a1` (30,631 bytes). Its README identifies the P-521 benchmark as ECDSA over secp521r1, using mbedTLS, wolfSSL, and OpenSSL. The benchmark's deterministic test path derives `d = SHA-512(seed)` as a big-endian scalar, hashes a 32-byte message with SHA-512, signs with RFC 6979, and emits fixed-width `r || s` (66 bytes each). It uses per-run HMAC-DRBG blinding for scalar operations. Those are reproducible benchmark conventions, not a Bitcoin consensus/proposal hybrid format or the only possible P-521 algorithm. The benchmark separately notes an experimental, nonstandard Schnorr-P-521 implementation in its ESP32-P4 prototype. Results are AI-produced and not independently reviewed per its README.

The benchmark's stateful C is a separate implementation by its author, checked byte-for-byte against the draft at the benchmark commit. Its license at that revision is MIT (copyright 2026 kdmukai), but copying it requires retaining attribution and reviewing its dependencies; the MIT license does not make it the normative source. Its source explicitly says benchmark-only, with no state management or secret erasure. It calls a slhdsa-c SHA compression function and is not directly drop-in on Krux/K210. Reuse/license obligations and dependency source must be handled explicitly.

## Krux integration facts

Krux/MaixPy has MicroPython native C modules (e.g. `secp256k1-embedded/mpy/libsecp256k1.c`, `micropython.mk`) and K210 `uhashlib_hw`/MaixPy SHA source. The K210 driver API (`sha256_init`, `sha256_update`, `sha256_final`, `sha256_hard_calculate`) resets the engine and uses a global accelerator. Krux Python explicitly chooses software `hashlib` or hardware `uhashlib_hw`. This POC can use Krux's existing hash source/backend, but the benchmark's SHA midstate-compression optimization does not map directly to that stateful hardware API. Host C verification and actual MaixPy module build are separate checks. No hand-coded accelerator is required or authorized.

## Paper-specific warning

The local analysis draft is not normative and itself says unaudited/not for deployment. The benchmark reports stateful timings by tree profile, and the paper's BXMSS-20 timing depends on keeping about 32 MiB of nodes in memory, a separate profile from 256-leaf UXMSS/BXMSS-8. Treat all timings as source-reported examples only, not K210 measurements. This POC implements the freestanding C99 SHRINCS, experimental P-521, and KEF v20 core (`src/shrincs_core/`) plus the K210 RV64 Renode RPC firmware and host simulator (`src/shrincs_poc/`), but it still has no rollback-resistant hardware counter, no physical K210 silicon timing calibration, no MicroPython/MaixPy firmware build, and no Bitcoin mainnet consensus integration.

## Approved POC decisions and next gate

As of 2026-12-14, the POC draft decisions are closed (see `docs/implementation-plan.md` §7 and `docs/process.md`):
- Active SHRINCS reference pin: newest local revision `37fd6d8a...` (`impl/shrincs.py`).
- Fixed FXMSS profile for K210 POC: **BXMSS depth 8** (`256` leaves, constant `660`-byte stateful signatures, `5,777`-byte stateless fallback).
- Hybrid button: experimental `SHRINCS + P-521` (`secp521r1`, matching the SeedSigner POC and Delving Bitcoin Tripwire discussions) using the benchmark ECDSA+SHA-512 black-box concatenation convention, explicitly labeled non-normative until an upstream hybrid BIP exists.
- Stateful signing draft: strict store-then-sign persistence on K210 flash/SD with loud POC rollback warning (non-SE media cannot prevent physical rollback).
- Implementation layering: 100% C cryptographic core (`src/shrincs_core/`) with Python bindings; UX/window/device logic in Python (`src/shrincs_poc/`). Avoid physical flash or real-time wall-clock claims until explicitly authorized and calibrated (WP6).
