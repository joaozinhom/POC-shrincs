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

This project does not yet include a POC-specific simulator entry point or Krux-compatible `src/boot.py`. The simulator dependencies are ready, but the upstream Krux simulator cannot run this SHRINCS-only scaffold until its runtime adapter and UI sequences are implemented. Dependency setup alone does not validate K210 cryptography.
