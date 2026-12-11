import gc
import sys
import time

import pygame as pg

from kruxsim import devices, events


class Display:
    def __init__(self):
        self.width = 240
        self.height = 320
        self.surface = pg.Surface((self.width, self.height))
        self.font = pg.freetype.SysFont("Menlo", 14)
        self.selected = 0

    def clear(self):
        self.surface.fill((0, 0, 0))

    def draw(self, lines, selected=0, title=""):
        self.clear()
        y = 18
        if title:
            self.font.render_to(self.surface, (8, y), title, (100, 220, 220))
            y += 28
        for index, label in enumerate(lines):
            color = (0, 0, 0) if index == selected else (240, 240, 240)
            background = (100, 220, 220) if index == selected else (0, 0, 0)
            self.font.render_to(self.surface, (12, y), label, color, background)
            y += 32
        pg.event.post(pg.event.Event(events.LCD_DISPLAY_EVENT, {"f": self.present}))

    def present(self):
        if pg.display.get_surface():
            screen = pg.display.get_surface()
            screen.fill((0, 0, 0))
            scaled = pg.transform.scale(self.surface, screen.get_size())
            screen.blit(scaled, (0, 0))


class Menu:
    def __init__(self, display, labels, selected=0, title=""):
        self.display = display
        self.labels = labels
        self.selected = selected
        self.title = title

    def render(self):
        self.display.draw(self.labels, self.selected, self.title)

    def move(self, delta):
        self.selected = (self.selected + delta) % len(self.labels)
        self.render()


class Page:
    def __init__(self, app):
        self.app = app

    def run(self):
        raise NotImplementedError


class Login(Page):
    def run(self):
        labels = ["Load SHRINCS key", "Create SHRINCS key", "Verify signature", "UI preview (no key)", "Shutdown"]
        actions = [
            self.app.show_unavailable,
            self.app.show_unavailable,
            self.app.show_unavailable,
            self.app.enter_preview,
            self.app.stop,
        ]
        return self.app.menu_loop("Login", labels, actions)


class Home(Page):
    def run(self):
        labels = ["Backup SHRINCS key", "Public key", "Sign", "Verify signature", "Shutdown"]
        actions = [
            self.app.show_unavailable,
            self.app.show_unavailable,
            self.app.show_sign_menu,
            self.app.show_unavailable,
            self.app.stop,
        ]
        return self.app.menu_loop("SHRINCS Home", labels, actions)


class SignMenu(Page):
    def run(self):
        labels = ["Message", "Back"]
        actions = [self.app.show_unavailable, self.app.back_to_home]
        return self.app.menu_loop("Sign", labels, actions)


class Preview(Page):
    def run(self):
        labels = ["Login tree", "Home tree", "Sign tree", "Back"]
        actions = [
            lambda: self.app.show_tree("Login", self.app.login_labels),
            lambda: self.app.show_tree("SHRINCS Home", self.app.home_labels),
            lambda: self.app.show_tree("Sign", ["Message", "Back"]),
            self.app.back_to_login,
        ]
        return self.app.menu_loop("UI preview only", labels, actions)


class SimulatorApp:
    def __init__(self, display):
        self.display = display
        self.running = True
        self.root = Login(self)
        self.login_labels = ["Load SHRINCS key", "Create SHRINCS key", "Verify signature", "UI preview (no key)", "Shutdown"]
        self.home_labels = ["Backup SHRINCS key", "Public key", "Sign", "Verify signature", "Shutdown"]

    def menu_loop(self, title, labels, actions):
        menu = Menu(self.display, labels, title=title)
        menu.render()
        while self.running:
            for event in pg.event.get():
                if event.type == pg.QUIT:
                    self.running = False
                    return
                if event.type == pg.KEYDOWN:
                    if event.key in (pg.K_DOWN, pg.K_RIGHT):
                        menu.move(1)
                    elif event.key in (pg.K_UP, pg.K_LEFT):
                        menu.move(-1)
                    elif event.key in (pg.K_RETURN, pg.K_SPACE):
                        action = actions[menu.selected]
                        action()
                        if self.running and self.root:
                            return
                if event.type == pg.MOUSEBUTTONDOWN and event.button == 1:
                    index = min(len(labels) - 1, max(0, (event.pos[1] - 50) // 64))
                    menu.selected = index
                    menu.render()
                    actions[index]()
                    if self.running:
                        return
            time.sleep(0.01)
        return

    def navigate(self, page):
        self.root = page
        page.run()

    def show_unavailable(self):
        self.show_message("Not implemented yet", "No key/signing code is included.")

    def show_message(self, title, message):
        self.display.draw([message, "Back"], 0, title)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and self.running:
            for event in pg.event.get():
                if event.type == pg.QUIT:
                    self.running = False
                    return
                if event.type == pg.KEYDOWN and event.key in (pg.K_RETURN, pg.K_SPACE, pg.K_ESCAPE):
                    return
            time.sleep(0.01)

    def show_tree(self, title, labels):
        self.show_message(title, "  >  ".join(labels))

    def enter_preview(self):
        self.navigate(Preview(self))

    def show_sign_menu(self):
        self.navigate(SignMenu(self))

    def back_to_login(self):
        self.navigate(Login(self))

    def back_to_home(self):
        self.navigate(Home(self))

    def stop(self):
        self.running = False


def login_menu_items(_app):
    return [
        ("Load SHRINCS key", None),
        ("Create SHRINCS key", None),
        ("Verify signature", None),
        ("UI preview (no key)", True),
        ("Shutdown", None),
    ]


def home_menu_items(_app):
    return [
        ("Backup SHRINCS key", None),
        ("Public key", None),
        ("Sign", True),
        ("Verify signature", None),
        ("Shutdown", None),
    ]


def run(device=devices.AMIGO, sequence=""):
    pg.init()
    pg.freetype.init()
    size = devices.WINDOW_SIZES.get(device, devices.WINDOW_SIZES[devices.AMIGO])
    screen = pg.display.set_mode(size, pg.SCALED, 32)
    pg.display.set_caption("Krux SHRINCS POC Simulator")
    display = Display()
    app = SimulatorApp(display)

    if sequence:
        from kruxsim.sequence import SequenceExecutor

        executor = SequenceExecutor(sequence)
    else:
        executor = None

    clock = pg.time.Clock()
    page = Login(app)
    page.run()
    while app.running:
        clock.tick(60)
        if executor:
            executor.execute()
        for event in pg.event.get():
            if event.type == pg.QUIT:
                app.running = False
            elif event.type == pg.KEYDOWN:
                pg.event.post(event)
        if screen:
            screen.fill((0, 0, 0))
            screen.blit(pg.transform.scale(display.surface, screen.get_size()), (0, 0))
            pg.display.flip()
    pg.quit()
    gc.collect()


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Preview the SHRINCS POC menus")
    parser.add_argument("--device", default="amigo", choices=["amigo", "m5stickv", "dock", "yahboom", "cube", "wonder-mv", "wonder-k", "tzt", "embed-fire"])
    parser.add_argument("--sequence", default="")
    args = parser.parse_args(argv)
    device_key = "maixpy_" + args.device.replace("-", "_")
    return run(getattr(devices, device_key.upper(), devices.AMIGO), args.sequence)


if __name__ == "__main__":
    raise SystemExit(main())
