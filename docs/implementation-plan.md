# Krux SHRINCS-only POC plan

Status: draft for review. Scope follows joaozinho's clarification: a standalone SHRINCS-only project in this folder, retaining Krux's navigation pattern. This intentionally differs from revision 2's original in-tree optional-feature goal. No firmware implementation, build, install, flash, or git command has been performed.

## 1. Goal and boundaries

Build a small, isolated K210 research POC for SHRINCS message signing and public-key verification. Keep the existing Krux firmware checkout untouched. Do not copy the full Krux project and then delete files; implement only the minimal boot, input/display, menu, storage, and SHRINCS paths required for the experiment.

Out of scope: Bitcoin PSBT/transaction signing, ECDSA/Schnorr, BIP32/BIP39, wallet/address flows, firmware update, production security claims, parameter-set changes, and hypertree pruning. A SHRINCS message signature does not spend Bitcoin on mainnet under the sources reviewed.

## 2. UI/navigation draft

Keep Krux's `Login` and `Home` roots, `Menu` callback navigation, explicit Back behavior, and button/touch interaction. Start with this reduced tree:

```text
Boot
├── Splash
├── Experimental SHRINCS disclaimer
└── Login root
    ├── Load SHRINCS key
    ├── Create SHRINCS key [unavailable until entropy design is reviewed]
    ├── Verify signature [no secret key required]
    └── Shutdown / Reboot

Home root (after key load)
├── Backup SHRINCS key [static encrypted backup only]
├── Public key
├── Sign
│   └── Message
│       ├── Load exact UTF-8 message bytes from SD or keypad
│       ├── Show full message, SHA-256 display digest, context and path
│       ├── Confirm
│       ├── Sign statelessly
│       ├── Self-verify
│       └── Export raw signature / versioned envelope [format TBD]
├── Verify signature
│   ├── Load message, context, public key and signature
│   ├── Verify without loading a secret key
│   └── Show valid / invalid
└── Shutdown / Reboot
```

The standard Krux menu includes `Sign > PSBT` and a Bitcoin message signer. PSBT is removed; the SHRINCS message flow is not BIP-137 and must not inherit Bitcoin Signed Message hashing. The tree above is intentionally reduced, not an exact full-Krux tree. Final labels, keypad-vs-SD message input, and transport remain review items.

Stateful controls are omitted, including the requested `Update backup` button. Revision 2 correctly prohibits putting a mutable state counter in a static backup, and ordinary SD/flash plus KEF does not establish rollback resistance. No stateful signature is enabled until a separate reviewed backend can prove monotonic state and commit it before signing.

## 3. Security and algorithm constraints

- Use only the fixed SHRINCS parameters from the reviewed spec; reject unknown FXMSS structures before expensive work.
- 48-byte seed comes from a reviewed CSRNG design. Krux camera capture returns a 32-byte digest and the dice flows are BIP39-oriented; do not concatenate camera digests, truncate hashes, or treat a counter as entropy.
- Public key is 48 bytes, secret key 82 bytes, stateless signature 5,777 bytes. Stateless signature budget 2^40 is an analysis budget, not a counter to persist.
- For phase 1, propose deterministic stateless signing (`opt_rand=None`) pending joaozinho's approval of the context bytes and message policy.
- Display exact message bytes (UTF-8 text in phase 1), the chosen context, public key identity, and selected stateless path before confirmation. Define a modest UI message-size limit separately from the spec maximum.
- Verify every generated signature locally before display/export. On failure, export nothing.
- Validate input lengths and structure before allocating or invoking expensive verification. Verification must work without secret-key loading.
- Keep secret key, static backup, public cache, and mutable state in separate records. A public tree cache contains no secret leaves; authenticate it against the expected root and rebuild or discard it on any mismatch.
- KEF is an envelope, not a rollback defense. Existing `MnemonicStorage` decodes BIP39 and must not be reused as a generic 48-byte store or have its format changed. If approved, add a distinct arbitrary-bytes KEF record/API.
- Restored static backups are stateless-only. No counter/exhaustion record appears in any backup, QR, export, or log.
- SHRINCS reference code is explicitly naive, non-constant-time, state-management-free, and demonstration-only. Any Python implementation is a research/reference implementation; native C requires separate approval and review.

## 4. Source pin review gate

The pasted revision-2 plan records these 2026-12-10 hashes:

- `SHRINCS.md`: `eebb623d6f2ddf0d99f98f470367ba84a2477c476e651b7dcd664ea686bd66ea`, 171,534 bytes.
- `impl/shrincs.py`: `ce8ea39991575854040e42bbacbe58585d92c81ae10fcb76cbf7839db29bb900`, 71,563 bytes.
- `docs/state.md`: `c7dc3dd9c56e0080dfbaf23ea7d28505a016b022e1016f3fc9da47c8f67c265f`, 13,281 bytes.

A live re-fetch in this session returned different files:

- `SHRINCS.md`: `6f2c26c31a21a8527ecec1ea47a0947054ca9b8eb1d365db68a89cb58a1a3df3`, 181,447 bytes.
- `impl/shrincs.py`: `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020`, 74,789 bytes.
- `docs/state.md`: `bc3e2da0e97c83e34f27ecd639478bf215a1a7f698034f62cd8d0a90e1eeb641`, 13,297 bytes.

That re-fetch corresponds to the local checkout at `/Users/joaorosa/shrincs-bip`, whose `impl/shrincs.py` is `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020` (74,789 bytes). That checkout is NOT the baseline.

Approved baseline decision: the implementation baseline is upstream commit `f6ec72bce4835a4b881a759c464c34c1aeb6d7a8`, with `impl/shrincs.py` SHA-256 `b633a58f63d1799f6494209c64a6dea17445df847543540f632dffcf97d7d3dc` and 71,077 bytes. This supersedes the pasted revision-2 `impl/shrincs.py` hash for the reference module; the other two files keep their 2026-12-10 hashes until separately approved. No vendored copy of the baseline exists in this repository yet (`vendor/` is absent).

Do not implement from the changed files or claim byte parity until all changed algorithm/state sections are reviewed and a new source pin is explicitly selected. The CLI defaults to the approved baseline hash `b633a58f...` and refuses a mismatch. It can accept an alternate expected hash for adapter testing, but that is not approval of the changed reference.

## 5. Architecture scaffold

```text
.
├── docs/implementation-plan.md
├── src/README.md                 # planned device modules and boundaries
├── tools/verify_shrincs.py       # host-only hash-pinned verifier adapter
├── tests/test_verify_cli.py      # adapter/CLI tests, no crypto claim
└── vendor/shrincs-bip/           # not populated until source pin review
```

Planned device layers, not implemented yet:

1. Minimal Krux-derived boot and `Page`/`Menu` interaction layer, with only Login, Home, key load/create, sign-message, verify, backup, and shutdown pages.
2. A host-testable Python reference core ported from the reviewed spec/reference, tested byte-for-byte against pinned vectors. Not a production security boundary.
3. Optional native C core only after explicit approval. It needs host sanitizer tests, MicroPython module/build wiring, and board-build review.
4. Static key record and KEF integration through a new arbitrary-bytes record. Do not change Krux's existing KEF or mnemonic store.
5. No state backend in the initial deliverable. A test-only abstract model may be added later; stateful device signing remains absent until a robust trust anchor is approved.

The K210 SHA-256 path is unmeasured. Existing Krux sources indicate the SDK resets/enables the SHA clock per call and feeds words through a polled FIFO; no chaining-state register is exposed by the cited SDK header. Confirm against the K210 TRM before concluding midstate cannot be loaded. Benchmark software cached-midstate and hardware paths separately, serialize access to the global engine, and report only measured results.

## 6. Work packages

WP0: re-fetch and reconcile SHRINCS spec/reference/state-guide changes, record hashes, review every implemented section, and generate deterministic host vectors with no real secrets.

WP1: finish the host CLI/reference adapter and malformed-input tests. Verify public-key length, context maximum, message/signature caps, exact byte handling, return codes, and pinned-source rejection.

WP2: port the minimal Krux-style UI shell and tests for button-only and touch navigation. Do not add signing pages before WP0/WP1 vectors pass.

WP3: review entropy design, fixed FXMSS tree/backup format, message context, and output envelope. Add no key generation or secret persistence before decisions are approved.

WP4: implement a Python reference core and fixed vectors. Native C is a separate approval gate; no K210 build is implied.

WP5: device benchmarking and KAT only after explicit approval for each device action. Measure keygen, sign, verify, peak RAM, tree-cache behavior, normal boot and ktool boot. Until measured, mark figures `not measured`.

WP6: static encrypted key backup, with no mutable state and restore-to-stateless-only. Test corrupt/truncated/wrong-key cases. Do not implement stateful signing or state-backup UI.

## 7. Decisions for review

- Sign raw UTF-8 message bytes only in phase 1? Confirm no transaction/PSBT path.
- Exact context bytes. Suggested, not approved: `b"krux-shrincs-message-v1"`.
- One fixed FXMSS structure for key format compatibility, or stateless-only POC with no need for a stateful structure? No default silently selected.
- Entropy collection and conditioning suitable for 48 bytes.
- Python-only research POC, or approval for native C secret-dependent implementation.
- Static backup encoding: versioned binary/hex/UR, or two mnemonic-compatible parts. The latter are not threshold shares and each part is a valid-looking standalone mnemonic.
- Output envelope fields and raw signature export; UR vs BBQr vs SD.
- Maximum message size and full-message review behavior on small displays.
- Whether stateful signing should remain out of scope until hardware with rollback-resistant storage is integrated.

## 8. Verification and non-goals

Four test files exist in `tests/` (plus three bare-metal Renode suites under `emulator/tests/`: `run_wp0.sh`, `run_wp1.sh`, `run_sha256.sh`, combined in `run_all.sh`). `tests/test_verify_cli.py` covers the host verifier CLI: valid and invalid signatures, exact input bytes, public-key rejection before the reference call, source-hash mismatch fail-closed, stateless and indicator-254 signature length validation, and the default hash matching the approved baseline. `tests/test_simulator_ui.py` covers the Python UI and simulator: the SHRINCS-only menu trees, sign and verify message flows, device names mapped to real Krux constants, unknown devices raising instead of falling back, `pc` accepted by both launchers, message source selection, disabled items not invoked, touch and button input mapping, touch coordinates on the centered portrait LCD, sequence action parsing, OpenCV QR decoding without native ZBar, and pygame keydown flag updates. `tests/test_native_core.py` covers the native C core by compiling `src/shrincs_core/primitives.c` and calling it through ctypes: `shrincs_f` output and its SHA-256 input format, repeated calls after an intermediate clear, error return without writing output on hash failure or bad address, and `shrincs_address_pack` big-endian fields plus rejection of an unknown type. `tests/test_emulator_assets.py` enforces guardrails on the Renode K210 platform, C# peripheral models, `.resc` scripts, and `.gitignore` rules.

These tests do not prove SHRINCS correctness, security, K210 execution, entropy quality, KEF interoperability, rollback resistance, power-loss behavior, or physical controls. No signing vectors are generated in this scaffold.

Before implementation, re-fetch and pin normative sources; write tests first; run focused tests with the existing `.venv` and `--no-sync`; preserve delayed imports and explicit hash-backend choice; avoid installs and all git commands. No flash, erase, boot, device KAT, or firmware build without explicit approval for that exact action. Never claim the draft scheme or this POC is production-ready.
