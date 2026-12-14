import gc
import os
import sys
import time
from pathlib import Path

from .hardware import MockContext
from .pages import Home, Login, MENU_CONTINUE

DEVICE_CHOICES = (
    "amigo",
    "m5stickv",
    "pc",
    "dock",
    "yahboom",
    "cube",
    "wonder-mv",
    "wonder-k",
    "tzt",
    "embed-fire",
)

DEVICE_CONSTANTS = {
    "amigo": "AMIGO",
    "m5stickv": "M5STICKV",
    "pc": "PC",
    "dock": "DOCK",
    "yahboom": "YAHBOOM",
    "cube": "CUBE",
    "wonder-mv": "WONDER_MV",
    "wonder-k": "WONDER_K",
    "tzt": "TZT",
    "embed-fire": "EMBEDFIRE",
}


def resolve_device(devices, name):
    try:
        constant = DEVICE_CONSTANTS[name]
    except KeyError:
        raise ValueError(f"Unknown device: {name}") from None
    return getattr(devices, constant)


def build_parser():
    import argparse

    parser = argparse.ArgumentParser(
        description="Run the standalone SHRINCS POC simulator"
    )
    parser.add_argument("--device", default="amigo", choices=DEVICE_CHOICES)
    parser.add_argument("--sequence", default="")
    return parser


class SimulatorApp:
    def __init__(self, device):
        import runtime

        self.ctx = MockContext(device)
        self.board_config = runtime.BOARD_CONFIG
        self.sequence_executor = runtime.SEQUENCE_EXECUTOR
        self.running = True
        self.error = None
        self.logged_in = False
        self.login = Login(self.ctx, self)
        self.home = Home(self.ctx, self)
        self.current = self.login
        self.splash_shown = False
        self.shown_error = False

    def run(self):
        try:
            self._run()
        except BaseException as error:
            self.error = error
            self.stop()

    def handle_key_event(self, key, buttons):
        self.ctx.input.push_key(key)
        if key == 13:
            buttons.buttons_control.enter_event_flag = True
        elif key == 1073741905:
            buttons.buttons_control.page_event_flag = True
        elif key == 1073741906:
            buttons.buttons_control.page_prev_event_flag = True

    def show_error(self, error):
        self.error = error
        self.shown_error = True
        self.running = False
        self.ctx.display.draw_centered_text(f"Error\n\n{error}")

    def _run(self):
        while self.running:
            if not self.splash_shown:
                self.ctx.display.draw_centered_text("SHRINCS POC\nSIMULATOR ONLY")
                self.splash_shown = True
            result = self.current.run()
            if result == MENU_CONTINUE:
                result = None
            if result is None:
                time.sleep(0.01)
                continue
            if result == 2:
                self.stop()
            elif self.current is self.login and self.logged_in:
                self.current = self.home
            elif self.current is self.home and not self.logged_in:
                self.current = self.login
            gc.collect()

    def stop(self):
        self.running = False

    def shutdown(self):
        self.ctx.display.draw_centered_text("Shutting down")
        self.stop()
        return 2

    def unavailable(self):
        self.ctx.display.draw_centered_text("Not implemented yet\n\nNo signer is included.")
        return 0

    def show_tree(self, title, labels):
        self.ctx.display.draw_centered_text(title + "\n\n" + " > ".join(labels))
        self.ctx.input.wait_for_button()

    def show_preview(self):
        from .pages import Preview

        return Preview(self.ctx, self).run()

    def show_sign(self):
        from .pages import Sign

        result = Sign(self.ctx, self).run()
        return 0 if result in (0, 1) else result

    def show_message_source(self):
        from .pages import MessageSource

        result = MessageSource(self.ctx, self).run()
        return 0 if result in (0, 1) else result

    def show_login(self):
        self.logged_in = False
        self.current = self.login
        return 0

    def show_home(self):
        self.logged_in = True
        self.current = self.home
        return 0

    def draw_menu(self, title, labels, selected):
        self.ctx.display.draw_menu(title, labels, selected)


def run(device, sequence=""):
    import pygame as pg
    from kruxsim import events, devices

    import runtime

    krux_root = Path(
        os.environ.get("KRUX_ROOT", Path(__file__).resolve().parents[3] / "krux")
    )
    krux_simulator = krux_root / "simulator"
    krux_source = krux_root / "src"
    if not (krux_simulator / "kruxsim").is_dir() or not (krux_source / "krux").is_dir():
        raise RuntimeError("Krux simulator/runtime checkout not found; set KRUX_ROOT")
    os.chdir(krux_simulator)
    sys.path[:0] = [str(krux_simulator), str(krux_source)]

    runtime.initialize(device)
    screen = pg.display.get_surface()
    sequence_executor = None
    if sequence:
        from kruxsim.sequence import SequenceExecutor

        sequence_executor = SequenceExecutor(sequence)
    if sequence_executor:
        runtime.register_sequence_executor(sequence_executor)

    app = SimulatorApp(device)
    if sequence_executor:
        app.ctx.input.sequence = sequence_executor
        app.ctx.input.sequence_board_config = app.board_config
    app_thread = __import__("threading").Thread(target=app.run, daemon=True)
    app_thread.start()
    clock = pg.time.Clock()

    try:
        while app_thread.is_alive():
            clock.tick(60)
            if sequence_executor:
                if not sequence_executor.commands:
                    app.stop()
                sequence_executor.execute()
            for event in pg.event.get():
                if event.type == pg.QUIT:
                    app.stop()
                elif event.type == events.SCREENSHOT_EVENT:
                    pg.image.save(screen, event.dict["filename"])
                elif event.type >= pg.USEREVENT:
                    callback = event.dict.get("f")
                    if callback:
                        callback()
                elif event.type == pg.KEYDOWN:
                    app.handle_key_event(event.key, runtime.BUTTONS)
                elif event.type == pg.MOUSEBUTTONDOWN and event.button == 1:
                    with app.ctx.display.lock:
                        if app.ctx.display.viewport.collidepoint(event.pos):
                            touchscreen = (
                                runtime.GT911.touch_control
                                if device == devices.WONDER_K
                                else runtime.CST816.touch_control
                                if device == devices.EMBEDFIRE
                                else runtime.FT6X36.touch_control
                            )
                            app.ctx.input.push_touch(
                                *event.pos,
                                app.ctx.display.viewport,
                                runtime.LCD.screen.get_size(),
                            )
                            touchscreen.trigger_event()
            with app.ctx.display.lock:
                screen.fill((0, 0, 0))
                surface = app.ctx.display.surface
                scaled = pg.transform.smoothscale(
                    surface, (app.ctx.display.width, app.ctx.display.height)
                )
                rect = scaled.get_rect(center=screen.get_rect().center)
                app.ctx.display.viewport = rect
                case_image = runtime.CASE_IMAGE
                if case_image is not None:
                    screen.blit(case_image, case_image.get_rect(center=screen.get_rect().center))
                screen.blit(scaled, rect)
            pg.display.flip()
    finally:
        app.stop()
        pg.quit()
        gc.collect()
    if app.error is not None:
        raise app.error


def main(argv=None):
    args = build_parser().parse_args(argv)
    from kruxsim import devices

    run(resolve_device(devices, args.device), args.sequence)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
