import importlib
import os
import sys
import types
from pathlib import Path

import pygame as pg

from kruxsim import devices
from kruxsim.mocks import board

DEVICE = devices.AMIGO
BOARD_CONFIG = None
LCD = None
SEQUENCE_EXECUTOR = None
CASE_IMAGE = None
FT6X36 = None
GT911 = None
CST816 = None
BUTTONS = None


MOCK_MODULES = (
    "uos_functions",
    "ujson",
    "urandom",
    "usys",
    "utime",
    "fpioa_manager",
    "Maix",
    "flash",
    "lcd",
    "machine",
    "image",
    "pmu",
    "deflate",
    "secp256k1",
    "qrcode",
    "sensor",
    "shannon",
    "ft6x36",
    "gt911",
    "cst816",
    "buttons",
    "rotary",
    "uhashlib_hw",
    "baseconv",
)


def register_device(device):
    global BOARD_CONFIG
    board.register_device(device)
    BOARD_CONFIG = board.BOARD_CONFIG
    BOARD_CONFIG["krux"]["pins"].pop("LED_W", None)
    if device == devices.PC:
        BOARD_CONFIG["type"] = "amigo"
        BOARD_CONFIG["lcd"]["height"] = devices.WINDOW_SIZES[device][0]
        BOARD_CONFIG["lcd"]["width"] = devices.WINDOW_SIZES[device][1]
    if "ENCODER" in BOARD_CONFIG["krux"]["pins"]:
        BOARD_CONFIG["krux"]["pins"].pop("ENCODER")
        BOARD_CONFIG["krux"]["pins"]["BUTTON_B"] = 37
        BOARD_CONFIG["krux"]["pins"]["BUTTON_C"] = 38
    return BOARD_CONFIG


def _install_port_shims():
    import os
    import threading

    from krux import hashes

    sys.modules["board"] = types.SimpleNamespace(config=BOARD_CONFIG)
    sys.modules["_thread"] = types.SimpleNamespace(
        allocate_lock=threading.Lock,
        start_new_thread=lambda function, args=(): threading.Thread(
            target=function, args=args, daemon=True
        ).start(),
    )
    sys.modules["sha256"] = hashes
    sys.modules["uopen"] = types.SimpleNamespace(open=open)
    sys.modules["uos"] = types.SimpleNamespace(
        listdir=lambda path: os.listdir(path.lstrip("/") if path.startswith("/sd") else path),
        remove=lambda path: os.remove(path.lstrip("/") if path.startswith("/sd") else path),
        stat=lambda path: os.stat(path.lstrip("/") if path.startswith("/sd") else path),
        statvfs=lambda path: (4096, 4096, 1_000_000, 900_000, 900_000, 0, 0, 0, 0, 255),
    )


def initialize(device):
    global DEVICE, BOARD_CONFIG, LCD, SEQUENCE_EXECUTOR, CASE_IMAGE, FT6X36, GT911, CST816, BUTTONS
    pg.init()
    pg.freetype.init()
    DEVICE = device
    BOARD_CONFIG = register_device(device)
    pg.display.set_mode(devices.WINDOW_SIZES[device], pg.SCALED, 32)
    CASE_IMAGE = devices.load_image(device)
    pg.display.set_caption("Krux SHRINCS POC Simulator")
    _install_port_shims()
    poc_src = str(Path(__file__).resolve().parents[1] / "src")
    if poc_src not in sys.path:
        sys.path.insert(0, poc_src)
    from shrincs_poc.qr_decoder import install_qr_decoder

    for module_name in MOCK_MODULES:
        if module_name == "sensor":
            install_qr_decoder()
        importlib.import_module(f"kruxsim.mocks.{module_name}")

    from kruxsim.mocks import buttons, lcd, pmu, sensor, ft6x36, gt911, cst816
    lcd.screen = pg.Surface((lcd.HEIGHT, lcd.WIDTH)).convert()
    lcd.portrait = True
    lcd.landscape = False

    LCD = lcd
    BUTTONS = buttons
    FT6X36 = ft6x36
    GT911 = gt911
    CST816 = cst816
    SEQUENCE_EXECUTOR = None
    return {
        "screen": pg.display.get_surface(),
        "case": CASE_IMAGE,
        "lcd": lcd,
        "buttons": buttons,
        "pmu": pmu,
        "sensor": sensor,
        "ft6x36": ft6x36,
        "gt911": gt911,
        "cst816": cst816,
    }


def register_sequence_executor(sequence_executor):
    global SEQUENCE_EXECUTOR
    SEQUENCE_EXECUTOR = sequence_executor
    from kruxsim.mocks import buttons, cst816, ft6x36, gt911, pmu, sensor

    for module in (buttons, pmu, sensor, ft6x36, gt911, cst816):
        register = getattr(module, "register_sequence_executor", None)
        if register:
            register(sequence_executor)
