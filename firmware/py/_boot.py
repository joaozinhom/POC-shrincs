"""Frozen MicroPython entrypoint for Krux SHRINCS-only K210 POC firmware.

Targets maixpy_wonder_mv (board=dan) and maixpy_yahboom (board=goE).
Reuses Krux's display, input, camera, SD, KEF, WDT, and power drivers while
replacing the Bitcoin wallet boot flow with the standalone SHRINCS POC UI.
"""

import gc
import time

from krux.power import power_manager

MIN_SPLASH_WAIT_TIME = 1000
SHRINCS_SPLASH = "KRUX\nSHRINCS POC\n\nBXMSS-8 + SLH-DSA\n(Research Only)"


def draw_splash():
    from krux.display import display

    display.initialize_lcd()
    display.clear()
    display.draw_centered_text(SHRINCS_SPLASH)


preimport_ticks = time.ticks_ms()
draw_splash()
gc.collect()

from krux.context import ctx
from krux.auto_shutdown import auto_shutdown

ctx.power_manager = power_manager
auto_shutdown.add_ctx(ctx)

postimport_ticks = time.ticks_ms()
if preimport_ticks + MIN_SPLASH_WAIT_TIME > postimport_ticks:
    time.sleep_ms(preimport_ticks + MIN_SPLASH_WAIT_TIME - postimport_ticks)

try:
    from shrincs_hw.app import run_shrincs_app

    run_shrincs_app(ctx)
finally:
    try:
        import shrincs

        shrincs.clear_cache()
    except Exception:
        pass
    ctx.clear()
    gc.collect()
    power_manager.shutdown()
