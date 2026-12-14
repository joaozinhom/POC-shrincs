import os
import sys
from pathlib import Path

POC_ROOT = None
KRUX_ROOT = None
KRUX_SIMULATOR = None
KRUX_SOURCE = None


def build_parser():
    from shrincs_poc.simulator import build_parser as build_poc_parser

    return build_poc_parser()


def main(argv=None):
    global POC_ROOT, KRUX_ROOT, KRUX_SIMULATOR, KRUX_SOURCE
    POC_ROOT = Path(__file__).resolve().parents[1]
    KRUX_ROOT = Path(os.environ.get("KRUX_ROOT", POC_ROOT.parent / "krux")).resolve()
    KRUX_SIMULATOR = KRUX_ROOT / "simulator"
    KRUX_SOURCE = KRUX_ROOT / "src"
    if not (KRUX_SIMULATOR / "kruxsim").is_dir() or not (KRUX_SOURCE / "krux").is_dir():
        raise SystemExit("Krux checkout not found. Set KRUX_ROOT to the Krux repository path.")

    os.chdir(KRUX_SIMULATOR)
    sys.path[:0] = [
        str(KRUX_SIMULATOR),
        str(KRUX_SOURCE),
        str(POC_ROOT / "simulator"),
        str(POC_ROOT / "src"),
    ]
    from kruxsim import devices
    from shrincs_poc.simulator import resolve_device, run

    args = build_parser().parse_args(argv)
    device = resolve_device(devices, args.device)
    run(device, args.sequence, backend=args.backend, log_level=args.log_level)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
