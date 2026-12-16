#!/usr/bin/env python3
"""Patch the staged MaixPy copy inside Docker to compile and register modshrincs.

Never touches ../krux on the host; operates strictly on the copied container
working tree at /src/firmware/MaixPy.
"""

from pathlib import Path
import sys


CMAKE_ANCHOR = 'set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DUR_USE_K210_SHA256")\n    endif()'
CMAKE_SNIPPET = """
    # SHRINCS post-quantum research core
    list(APPEND ADD_INCLUDE "${mpy_port_dir}/src/shrincs")
    append_srcs_dir(ADD_SRCS "port/src/shrincs")"""

MPCONFIG_ANCHOR = "#if CONFIG_MAIXPY_BC_UR_ENABLE\n    #define MODULE_BC_UR_ENABLED (1)\n#endif"
MPCONFIG_SNIPPET = "\n\n#define MODULE_SHRINCS_ENABLED (1)"


def patch_file(path: Path, anchor: str, snippet: str, marker: str) -> None:
    text = path.read_text(encoding="utf-8")
    if marker in text:
        return
    if anchor not in text:
        raise SystemExit(f"ERROR: expected anchor not found in {path}")
    updated = text.replace(anchor, anchor + snippet, 1)
    path.write_text(updated, encoding="utf-8")


def main(argv: list[str]) -> int:
    maixpy_root = Path(argv[1]) if len(argv) > 1 else Path("/src/firmware/MaixPy")
    cmake_path = maixpy_root / "components/micropython/CMakeLists.txt"
    mpconfig_path = maixpy_root / "components/micropython/port/include/mpconfigport.h"
    patch_file(cmake_path, CMAKE_ANCHOR, CMAKE_SNIPPET, 'port/src/shrincs')
    patch_file(mpconfig_path, MPCONFIG_ANCHOR, MPCONFIG_SNIPPET, "MODULE_SHRINCS_ENABLED")
    print(f"Patched staged MaixPy at {maixpy_root} for modshrincs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
