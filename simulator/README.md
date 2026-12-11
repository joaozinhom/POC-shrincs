# Simulator environment

`pyproject.toml` declares Krux's simulator Python dependencies as normal project dependencies. Install the environment with:

```text
uv sync
```

Run the current host-side checks with:

```text
uv run poe test-simple
uv run poe verify-help
```

Run the POC simulator using Krux's `kruxsim` mocks:

```text
uv run poe simulator-amigo
```

The launcher uses `../krux` by default. Set `KRUX_ROOT` if the Krux checkout is elsewhere. The project declares the simulator dependencies in `pyproject.toml`, including `PyQRCode` and `pycryptodome`; run `uv sync` if the environment is stale.

The display is drawn through Krux's LCD/font mocks and the touch/input mapping uses the same centered LCD viewport as `kruxsim`. `--sequence` accepts Krux sequence commands such as `press BUTTON_B`, `touch 240 230`, and `screenshot file.png`. QR decoding uses OpenCV lazily, avoiding the native ZBar dependency and its startup crash. Camera QR decoding is an approximation and does not validate K210 cryptography.
