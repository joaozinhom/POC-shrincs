# Device source scaffold

No device code is implemented yet. Do not treat this directory as buildable firmware.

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
