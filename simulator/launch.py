import os
import sys
from pathlib import Path

POC_ROOT = None
KRUX_ROOT = None
KRUX_SIMULATOR = None
KRUX_SOURCE = None


def main(argv=None):
    import argparse

    global POC_ROOT, KRUX_ROOT, KRUX_SIMULATOR, KRUX_SOURCE
    POC_ROOT = Path(__file__).resolve().parents[1]
    KRUX_ROOT = Path(os.environ.get("KRUX_ROOT", POC_ROOT.parent / "krux")).resolve()
    KRUX_SIMULATOR = KRUX_ROOT / "simulator"
    KRUX_SOURCE = KRUX_ROOT / "src"
    if not (KRUX_SIMULATOR / "kruxsim").is_dir() or not (KRUX_SOURCE / "krux").is_dir():
        raise SystemExit("Krux checkout not found. Set KRUX_ROOT to the Krux repository path.")

    parser = argparse.ArgumentParser(description="Run the standalone SHRINCS POC simulator")
    parser.add_argument(
        "--device",
        default="amigo",
        choices=["pc", "amigo", "m5stickv", "dock", "yahboom", "cube", "wonder-mv", "wonder-k", "tzt", "embed-fire"],
    )
    parser.add_argument("--sequence", default="")
    args = parser.parse_args(argv)

    os.chdir(KRUX_SIMULATOR)
    sys.path[:0] = [
        str(KRUX_SIMULATOR),
        str(KRUX_SOURCE),
        str(POC_ROOT / "simulator"),
        str(POC_ROOT / "src"),
    ]
    from kruxsim import devices
    from shrincs_poc.simulator import run

    device_key = "maixpy_" + args.device.replace("-", "_")
    device = getattr(devices, device_key.upper(), devices.AMIGO)
    run(device, args.sequence)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
