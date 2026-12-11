import gc
import os
import sys
import time
from pathlib import Path

from .hardware import MockContext
from .pages import Home, Login, MENU_CONTINUE


class SimulatorApp:
    def __init__(self, device):
        from . import runtime

        self.ctx = MockContext(device)
        self.board_config = runtime.BOARD_CONFIG
        self.sequence_executor = runtime.SEQUENCE_EXECUTOR
        self.running = True
        self.logged_in = False
        self.login = Login(self.ctx, self)
        self.home = Home(self.ctx, self)
        self.current = self.login
        self.splash_shown = False

    def run(self):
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

    def show_error(self, error):
        self.ctx.display.draw_centered_text("Error\n\n" + str(error))
        self.ctx.input.wait_for_button()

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

    from . import runtime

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
    from kruxsim.sequence import SequenceExecutor

    sequence_executor = SequenceExecutor(sequence) if sequence else None
    if sequence_executor:
        runtime.register_sequence_executor(sequence_executor)

    app = SimulatorApp(device)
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
                    pass
                elif event.type >= pg.USEREVENT:
                    callback = event.dict.get("f")
                    if callback:
                        callback()
                elif event.type == pg.KEYDOWN:
                    app.ctx.input.push_key(event.key)
                elif event.type == pg.MOUSEBUTTONDOWN and event.button == 1:
                    app.ctx.input.push_touch(
                        event.pos[0], event.pos[1], screen.get_size()
                    )
                elif event.type == pg.MOUSEBUTTONUP:
                    app.ctx.input.release_touch()
            screen.fill((0, 0, 0))
            surface = app.ctx.display.surface
            rotated = pg.transform.rotate(surface, 90)
            scaled = pg.transform.scale(rotated, screen.get_size())
            screen.blit(scaled, (0, 0))
            pg.display.flip()
    finally:
        app.stop()
        pg.quit()
        gc.collect()


def main(argv=None):
    import argparse

    from kruxsim import devices

    parser = argparse.ArgumentParser(description="Run the standalone SHRINCS POC simulator")
    parser.add_argument(
        "--device",
        default="amigo",
        choices=["amigo", "m5stickv", "dock", "yahboom", "cube", "wonder-mv", "wonder-k", "tzt", "embed-fire"],
    )
    parser.add_argument("--sequence", default="")
    args = parser.parse_args(argv)
    device_key = "maixpy_" + args.device.replace("-", "_")
    run(getattr(devices, device_key.upper(), devices.AMIGO), args.sequence)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
