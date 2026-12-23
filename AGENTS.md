# AGENTS.md — Krux SHRINCS-Only POC

## Non-Negotiable Rules

1. **Firmware ↔ Simulator Screen Parity (CRITICAL):**
   The user inspects and verifies screen layouts using the desktop simulator (`uv run --no-sync poe simulator-<device>`). Every UI, screen-text, label, color, or user-flow change made in the K210 hardware firmware (`firmware/py/shrincs_hw/app.py`) **MUST** also be applied identically to the desktop simulator (`src/shrincs_poc/simulator.py`), and vice versa. Keep automated tests asserting exact screen-text parity between both.
2. **No Unapproved File Edits & No Git Commands:**
   Always propose exact diffs and get explicit user approval before creating, modifying, or deleting files. Never run `git` commands without explicit permission.
3. **Hermes Skills:**
   Consult `~/.hermes/skills/hardwallets/krux/SKILL.md`, `~/.hermes/skills/hardwallets/maixpy/SKILL.md`, and `~/.hermes/skills/software-development/test-driven-development/SKILL.md` (read-only) when modifying firmware, simulator UI, or tests. Follow strict TDD (RED -> GREEN).

## Repository Map

- `src/shrincs_core/` — Freestanding C99 crypto core (`shrincs`, `p521`, `kef_raw`, `primitives`, `sha256_sw`) shared by host `NativeCBridge`, Renode RV64 RPC, and MaixPy `modshrincs.c`.
- `firmware/py/shrincs_hw/` — MicroPython v1.11 K210 hardware UI (`app.py`, `envelope.py`, `storage.py`, `_boot.py`).
  - **No f-strings** anywhere under `firmware/py/` (enforced by AST test). Use `%` formatting.
  - Use `time.ticks_ms()` + `time.ticks_diff()` for on-device timers (never raw subtraction; avoid `ticks_us()` for long ops because it wraps every ~8.9 min).
  - Use `_show_timed_result()` (`draw_centered_text(..., theme.go_color)` + `wait_for_button()`) for measurement/result screens instead of 2 s `flash_success()`.
- `src/shrincs_poc/` — Desktop simulator (`simulator.py`, `pages.py`, `hardware.py`, `device_bridge.py`, `export.py`) mirroring `firmware/py/shrincs_hw/` screens.
  - Log emulator-only diagnostics (such as `RV64 inst` / `minstret`) via `BACKEND_LOGGER.info(...)` in the terminal rather than diverging the on-screen text from `firmware/py/shrincs_hw/app.py`.
- `emulator/` — Renode 1.17.1 K210 full-system emulator and WP0–WP6 benchmarks/calibration.

## Security & Timing Invariants

- **Store-then-Sign:** Commit incremented leaf counter with read-back verification *before* signing.
- **Corruption & Backup Restore:** Any corrupted flash state slot or restored KEF backup MUST stay strictly stateless-only (never fall back to an older slot).
- **Backup IV:** MaixPy has no `os.urandom`; derive AES-GCM IV from fresh camera entropy + persisted monotonic counter + ticks, and fail loudly on missing/weak entropy.
- **Timing Claims:** Never report host C or Renode virtual/wall-clock timings as calibrated K210 silicon timings (`WP6` remains `uncalibrated_no_hardware_data` until physical board measurements are captured).

## Verification Commands

Always pass `--no-sync` when `.venv` exists (never install packages implicitly):

- Firmware HW module + guardrail tests: `uv run --no-sync pytest --cache-clear tests/test_firmware_hw_modules.py -v`
- Base unit/UI suite: `uv run --no-sync poe test-unit`
- Format check: `uv run --no-sync poe format-check`
- Do not run full Docker firmware builds, Renode full suites, or hardware flashing unless explicitly requested.
