# Device source scaffold

Device firmware is not implemented and this directory is not buildable firmware. Host-side scaffolding exists; the planned device layout below is not present.

## What exists

- `src/shrincs_poc/` — Python package with the standalone SHRINCS UI, pages, simulator, mock hardware, UI tree and QR decoder. It runs on the host under the simulator launcher and has no device build.
- `src/shrincs_core/` — native C primitives in `primitives.c` and `primitives.h`, implementing `shrincs_f` and `shrincs_address_pack`. `tests/test_native_core.py` compiles and exercises them.

## Planned layout (not present)

Proposed minimal modules after plan and source-pin review:

```text
src/
├── boot.py
└── krux_poc/
    ├── context.py
    ├── pages/
    │   ├── login.py
    │   ├── home.py
    │   ├── shrincs_key.py
    │   ├── sign_message.py
    │   ├── verify_signature.py
    │   └── backup.py
    ├── shrincs/       # reference core, then optional native binding
    ├── key_record.py  # static secret record only, no counter
    └── kef_record.py  # separate arbitrary-bytes envelope integration
```

The navigation should reuse Krux's `Page`/`Menu` callback pattern and keep delayed imports and explicit memory cleanup. Do not copy Krux wallet, PSBT, BIP39, address, firmware-update, or release code into this POC. Stateful signing must not be added without an approved rollback-resistant backend.
