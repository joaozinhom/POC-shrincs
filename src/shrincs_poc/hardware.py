KEY_ACTIONS = {
    13: "select",
    1073741905: "next",
    1073741906: "previous",
    1073741904: "back",
    27: "back",
}


def _surface_locked(method):
    def wrapper(self, *args, **kwargs):
        with self.lock:
            return method(self, *args, **kwargs)

    return wrapper


def window_to_lcd(position, viewport, lcd_size):
    screen_x, screen_y = position
    left, top, width, height = viewport
    lcd_width, lcd_height = lcd_size
    lcd_x = round((screen_x - left) * lcd_width / width)
    lcd_y = round((screen_y - top) * lcd_height / height)
    if not (0 <= screen_x - left < width and 0 <= screen_y - top < height):
        return None
    return lcd_x, lcd_y


def menu_row_index(y, row_bounds):
    for index, (top, bottom) in enumerate(row_bounds):
        if top <= y < bottom:
            return index
    return None


def _viewport_tuple(viewport):
    if hasattr(viewport, "left"):
        return viewport.left, viewport.top, viewport.width, viewport.height
    if len(viewport) == 2:
        return 0, 0, viewport[0], viewport[1]
    return viewport


class Display:
    def __init__(self):
        import threading
        import runtime

        self.lock = threading.RLock()
        self.width = runtime.LCD.width()
        self.height = runtime.LCD.height()
        self.surface = runtime.LCD.screen
        self.menu_row_bounds = []
        self.viewport = None

    @_surface_locked
    def clear(self):
        self.surface.fill((0, 0, 0))
        self._refresh()

    @_surface_locked
    def draw_centered_text(self, text, color=0xFFFF):
        import runtime
        from kruxsim import devices

        lcd = runtime.LCD
        board = runtime.BOARD_CONFIG
        font = devices.load_font(board["type"])[0]
        self.surface.fill((0, 0, 0))
        lines = str(text).splitlines() or [""]
        line_height = font.get_sized_height()
        y = max(8, (self.height - len(lines) * line_height) // 2)
        for line in lines:
            rendered, _ = font.render(line, lcd.rgb565torgb888(color))
            x = max(4, (self.width - rendered.get_width()) // 2)
            self.surface.blit(rendered, (x, y))
            y += line_height
        self._refresh()

    @_surface_locked
    def draw_menu(self, title, labels, selected):
        import runtime
        import pygame as pg
        from kruxsim import devices

        lcd = runtime.LCD
        board = runtime.BOARD_CONFIG
        width, height = self.width, self.height
        font_width, font_height = board["krux"]["display"]["font"]
        padding = max(font_height // 2, 4)
        menu_top = font_height * 2
        menu_height = max(1, height - menu_top - padding)
        row_height = menu_height / max(len(labels), 1)
        self.menu_row_bounds = []
        self.surface.fill((0, 0, 0))
        font = devices.load_font(board["type"])[0]
        if title:
            title_text, _ = font.render(title, lcd.rgb565torgb888(0xFF07))
            self.surface.blit(
                title_text, (max(0, (width - title_text.get_width()) // 2), padding)
            )
        for index, label in enumerate(labels):
            top = int(menu_top + index * row_height)
            bottom = int(menu_top + (index + 1) * row_height)
            self.menu_row_bounds.append((top, bottom))
            color = lcd.rgb565torgb888(0xE0B2 if index == selected else 0x0000)
            pg.draw.rect(self.surface, color, (0, top, width, max(1, bottom - top)))
            text = self._wrap(label, max(1, (width - 12) // max(font_width, 1)))
            text_y = top + max(1, (bottom - top - len(text) * font_height) // 2)
            for line in text:
                rendered, _ = font.render(line, lcd.rgb565torgb888(0xFFFF))
                self.surface.blit(rendered, (padding, text_y))
                text_y += font_height
        self._refresh()

    @_surface_locked
    def draw_qr(self, data, subtitle=""):
        import pyqrcode
        import pygame as pg
        import runtime
        from kruxsim import devices

        lcd = runtime.LCD
        board = runtime.BOARD_CONFIG
        font = devices.load_font(board["type"])[0]
        self.surface.fill((255, 255, 255))

        qr = pyqrcode.create(data, error="L")
        lines = [row for row in qr.text(quiet_zone=2).splitlines() if row]
        modules = max(1, len(lines))
        caption_h = font.get_sized_height() * 2 + 8
        avail = max(32, min(self.width, self.height - caption_h))
        cell = max(1, avail // modules)
        qr_px = cell * modules
        ox = max(0, (self.width - qr_px) // 2)
        oy = max(0, (self.height - caption_h - qr_px) // 2)
        for r, row in enumerate(lines):
            for c, ch in enumerate(row):
                if ch == "1":
                    pg.draw.rect(
                        self.surface,
                        (0, 0, 0),
                        (ox + c * cell, oy + r * cell, cell, cell),
                    )
        if subtitle:
            pg.draw.rect(
                self.surface,
                (0, 0, 0),
                (0, self.height - caption_h, self.width, caption_h),
            )
            y = self.height - caption_h + 4
            for line in str(subtitle).splitlines()[:2]:
                rendered, _ = font.render(line, lcd.rgb565torgb888(0xFFFF))
                x = max(4, (self.width - rendered.get_width()) // 2)
                self.surface.blit(rendered, (x, y))
                y += font.get_sized_height()
        self._refresh()

    @_surface_locked
    def draw_progress(self, title, stage, percent, detail=""):
        import pygame as pg
        import runtime
        from kruxsim import devices

        lcd = runtime.LCD
        board = runtime.BOARD_CONFIG
        font = devices.load_font(board["type"])[0]
        pct = max(0, min(100, int(percent)))

        self.surface.fill((0, 0, 0))
        lh = font.get_sized_height()
        y = max(12, self.height // 2 - lh * 3)

        title_surf, _ = font.render(str(title), lcd.rgb565torgb888(0xFF07))
        self.surface.blit(
            title_surf, (max(4, (self.width - title_surf.get_width()) // 2), y)
        )
        y += lh + 8

        stage_surf, _ = font.render(f"{stage} ({pct}%)", lcd.rgb565torgb888(0xFFFF))
        self.surface.blit(
            stage_surf, (max(4, (self.width - stage_surf.get_width()) // 2), y)
        )
        y += lh + 10

        bar_margin = max(16, self.width // 10)
        bar_w = max(40, self.width - 2 * bar_margin)
        bar_h = max(16, lh)
        pg.draw.rect(self.surface, (80, 80, 80), (bar_margin, y, bar_w, bar_h), width=2)
        fill_w = int((bar_w - 4) * pct / 100.0)
        if fill_w > 0:
            pg.draw.rect(
                self.surface, (0, 200, 90), (bar_margin + 2, y + 2, fill_w, bar_h - 4)
            )
        y += bar_h + 10

        if detail:
            det_surf, _ = font.render(str(detail), lcd.rgb565torgb888(0xC618))
            self.surface.blit(
                det_surf, (max(4, (self.width - det_surf.get_width()) // 2), y)
            )
        self._refresh()

    @staticmethod
    def _wrap(text, max_chars):
        words = text.split()
        lines = []
        line = ""
        for word in words:
            candidate = word if not line else line + " " + word
            if len(candidate) > max_chars and line:
                lines.append(line)
                line = word
            else:
                line = candidate
        if line:
            lines.append(line)
        return lines or [""]

    def _refresh(self):
        return None


class MockInput:
    def __init__(self, device, display=None):
        self.device = device
        self.display = display
        self.keys = []
        self.touch = None
        self.sequence = None
        self.sequence_board_config = None
        self.is_running = None
        self.width = 240
        self.height = 320

    def push_key(self, key):
        if key in KEY_ACTIONS:
            self.keys.append(KEY_ACTIONS[key])

    def push_touch(self, x, y, viewport, lcd_size):
        point = window_to_lcd((x, y), _viewport_tuple(viewport), lcd_size)
        if point is not None:
            self.touch = point

    def release_touch(self):
        pass

    def next_action(self, accept_any_touch=False):
        if self.keys:
            return self.keys.pop(0)
        if self.touch is not None:
            _, y = self.touch
            self.touch = None
            if self.display is None:
                return ("touch", None) if accept_any_touch else None
            row = menu_row_index(y, self.display.menu_row_bounds)
            if row is not None:
                return ("touch", row)
            return ("touch", None) if accept_any_touch else None
        if self.sequence is not None:
            return self.sequence_action(self.sequence, self.sequence_board_config)
        return None

    def sequence_action(self, sequence, board_config):
        if self.display is None:
            return None
        if sequence and sequence.touch_pos:
            x, y = int(sequence.touch_pos[0]), int(sequence.touch_pos[1])
            width = board_config["lcd"]["width"]
            height = board_config["lcd"]["height"]
            sequence.touch_pos = None
            row = menu_row_index(
                x if height > width else y, self.display.menu_row_bounds
            )
            return ("touch", row) if row is not None else None
        if sequence and sequence.key is not None:
            key = sequence.key
            sequence.key = None
            if isinstance(key, str):
                key = {
                    "BUTTON_A": 13,
                    "BUTTON_B": 1073741905,
                    "BUTTON_C": 1073741906,
                }.get(key)
            return KEY_ACTIONS.get(key)
        return None

    def wait_for_button(self, should_continue=None):
        import time

        check = should_continue if should_continue is not None else self.is_running
        while check is None or check():
            action = self.next_action(accept_any_touch=True)
            if action is not None:
                return action
            time.sleep(0.01)
        return "back"


class MockContext:
    def __init__(self, device):
        self.display = Display()
        self.input = MockInput(device, self.display)


def dispatch_touch(position, viewport, lcd_size, input_device):
    if not viewport.collidepoint(position):
        return False
    input_device.push_touch(*position, viewport, lcd_size)
    return True


def initialize_display(device):
    import pygame as pg
    from kruxsim import devices

    pg.display.set_mode(
        devices.WINDOW_SIZES.get(device, devices.WINDOW_SIZES[devices.AMIGO]),
        pg.SCALED,
        32,
    )
