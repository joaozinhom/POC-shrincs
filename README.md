# Krux SHRINCS-only POC

Standalone research POC scaffold for SHRINCS on K210, using Krux's page/menu interaction pattern. This is not a patch to the full Krux firmware. Existing Bitcoin signing, wallet, address, mnemonic, PSBT, and firmware-update flows are deliberately out of scope.

Status: planning and host-verifier adapter scaffold only. There is no on-device signer, entropy implementation, key store, state backend, or firmware build here. SHRINCS remains a draft and this project makes no production-security claim.

## Current safety boundary

The POC is stateless-only until an approved rollback-resistant state backend exists. A KEF-encrypted SD backup is not rollback-resistant. The static key backup must never contain a state counter. Restored/imported keys start stateless-only. The proposed `Update state backup` button is therefore intentionally omitted; there is no safe stateful counter to back up or restore.

No Bitcoin transaction authorization is implemented. Phase 1 proposes exact-byte message signing only, with the verifier/context parameters shown before confirmation.

## Navigation proposal

The tree keeps Krux's Login/Home/Menu split while removing unrelated functions:

```text
Boot
├── Splash
├── Experimental SHRINCS disclaimer
└── Login
    ├── Load SHRINCS key
    ├── Create SHRINCS key [blocked pending entropy design]
    ├── Verify signature
    └── Shutdown / Reboot

Home (key loaded)
├── Backup SHRINCS key [static secret only, KEF encrypted]
├── Public key
├── Sign
│   └── Message
├── Verify signature
└── Shutdown / Reboot
```

This is a proposed SHRINCS-only adaptation, not a byte-for-byte copy of the full Krux menu tree. Stateful signing and its counter/status/backup controls are absent while the backend is unapproved.

## Development environment

The project pins Python 3.12.15 and declares Krux's simulator Python dependencies as default dependencies, so `uv sync` installs the test and simulator dependency sets without an extra flag. Commands:

```text
uv sync
uv run poe test-simple
uv run poe verify-help
```

The POC simulator launcher reuses Krux's `kruxsim` mocks and LCD/font mocks for the standalone menu UI. `pyproject.toml` declares the simulator dependencies (including `PyQRCode` and `pycryptodome`); QR decoding uses OpenCV lazily instead of native ZBar. Run `uv sync`, then `uv run poe simulator-amigo`. See `simulator/README.md` for sequences and input behavior.

## Host verifier

`tools/verify_shrincs.py` is a standard-library CLI adapter around a separately supplied, hash-pinned `shrincs.py` reference. It accepts exact message bytes from a file, context and public key as hex arguments, and a raw signature file. It validates bounds and source hash before importing the reference. The reference is not bundled yet because the upstream files differ from the hashes in the supplied revision-2 plan and must be re-reviewed first.

Example after placing the reviewed reference at `vendor/shrincs-bip/impl/shrincs.py`:

```text
python3 tools/verify_shrincs.py \
  --message message.bin \
  --context-hex 6b7275782d736872696e63732d6d6573736167652d7631 \
  --public-key-hex <96 hex characters> \
  --signature signature.bin
```

The default expected reference SHA-256 is the approved baseline `b633a58f...` (upstream commit `f6ec72bc`, `impl/shrincs.py` at 71,077 bytes). The local checkout at `/Users/joaorosa/shrincs-bip` has hash `37fd6d8a...` (74,789 bytes), which is not the baseline. No vendored copy of the baseline exists in this repository yet (`vendor/` is absent). The CLI exits 0 for a valid signature, 1 for an invalid signature, and 2 for input/source errors. See `python3 tools/verify_shrincs.py --help`.

## Layout

Key paths in this repository:

- `emulator/` — Renode K210 work, including `emulator/docs/gap-matrix.md`, `emulator/docs/sources-pin.md`, `emulator/renode/scripts/` and the WP0 bare-metal tests under `emulator/tests/`.
- `src/shrincs_core/` — native C primitives `primitives.c` and `primitives.h`.
- `src/shrincs_poc/` — Python UI and simulator package.
- `docs/k210-emulator-plan.md` — the Portuguese emulator plan.
- `docs/shrincs-source-audit.md` — the SHRINCS source audit.
- `docs/implementation-plan.md` — the POC plan, source pins and test coverage.

## Review gates

Before device implementation, joaozinho must decide the items in `docs/implementation-plan.md`, especially entropy construction, fixed tree structure, Python-vs-C boundary, context bytes, export format, and whether stateful signing is ever in scope. Source drift is also a gate. No packages are installed and no hardware action is authorized by this scaffold.
