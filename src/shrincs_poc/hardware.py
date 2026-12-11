KEY_ACTIONS = {
    1073741905: "next",
    1073741903: "next",
    ord("a"): "next",
    1073741906: "previous",
    1073741904: "previous",
    ord("b"): "previous",
    13: "select",
    32: "select",
    27: "back",
}


class Display:
    def __init__(self):
        import pygame as pg

        self.width = 240
        self.height = 320
        self.surface = pg.Surface((self.width, self.height))
        self.font = pg.freetype.SysFont("Menlo", 14)

    def clear(self):
        self.surface.fill((0, 0, 0))
        self._refresh()

    def draw_centered_text(self, text):
        self.clear()
        lines = str(text).splitlines() or [""]
        y = max(8, (self.height - len(lines) * 20) // 2)
        for line in lines:
            rendered, _ = self.font.render(line, (240, 240, 240))
            x = max(4, (self.width - rendered.get_width()) // 2)
            self.surface.blit(rendered, (x, y))
            y += 20
        self._refresh()

    def draw_menu(self, title, labels, selected):
        from . import runtime

        lcd = runtime.LCD
        board = runtime.BOARD_CONFIG
        width, height = self.width, self.height
        font_width, font_height = board["krux"]["display"]["font"]
        padding = max(font_height // 2, 4)
        max_chars = max(1, (width - 12) // max(font_width, 1))
        entries = [(index, self._wrap(label, max_chars)) for index, label in enumerate(labels)]
        row_height = font_height + max(2, font_height // 2)
        content_height = sum(len(lines) * row_height for _, lines in entries)
        start_y = max(font_height * 2 + padding, (height - content_height) // 2)
        selected_center = start_y + sum(
            len(lines) * row_height for index, lines in entries if index < selected
        ) + len(entries[selected][1]) * row_height // 2
        viewport_top = max(font_height * 2 + padding, selected_center - (height // 2))
        y = start_y - viewport_top
        background = lcd.rgb565torgb888(0x0000)
        for index, lines in entries:
            foreground = lcd.rgb565torgb888(0xFFFF)
            row_background = lcd.rgb565torgb888(0xE0B2 if index == selected else 0x0000)
            for line in lines:
                rendered, _ = runtime.load_font(board["type"])[0].render(
                    line, foreground, row_background
                )
                x = max(padding, (width - rendered.get_width()) // 2)
                self.surface.blit(rendered, (x, y))
                y += row_height
        if title:
            title_text, _ = runtime.load_font(board["type"])[0].render(
                title, lcd.rgb565torgb888(0xFF07), background
            )
            self.surface.blit(
                title_text, (max(0, (width - title_text.get_width()) // 2), padding)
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
        import pygame as pg
        from kruxsim import events

        pg.event.post(pg.event.Event(events.LCD_DISPLAY_EVENT, {"f": lambda: None}))


class MockInput:
    def __init__(self, device):
        self.device = device
        self.keys = []
        self.touch = None
        self.width = 240
        self.height = 320

    def push_key(self, key):
        self.keys.append(key)

    def push_touch(self, x, y, window_size):
        py_x, py_y = window_size
        x = int(x * self.width / max(py_x, py_y))
        y = int(y * self.height / min(py_x, py_y))
        self.touch = (x, y)

    def release_touch(self):
        pass

    def next_action(self):
        if self.keys:
            key = self.keys.pop(0)
            if key in KEY_ACTIONS:
                return KEY_ACTIONS[key]
        if self.touch is not None:
            _, y = self.touch
            self.touch = None
            return "touch", self._row_from_touch(y=y)
        return None

    def sequence_action(self, sequence, board_config):
        if sequence and sequence.touch_pos:
            x, y = sequence.touch_pos
            width = board_config["lcd"]["width"]
            height = board_config["lcd"]["height"]
            sequence.touch_pos = None
            return "touch", self._row_from_touch(x, y, width, height)
        if sequence and sequence.key is not None:
            key = sequence.key
            sequence.key = None
            return KEY_ACTIONS.get(key)
        return None

    def wait_for_button(self):
        while True:
            action = self.next_action()
            if action is not None:
                return action

    @staticmethod
    def _row_from_touch(x=0, y=0, width=240, height=320):
        portrait_y = x if width > height else y
        return min(5, max(0, (portrait_y - 30) // 40))


class MockContext:
    def __init__(self, device):
        self.display = Display()
        self.input = MockInput(device)


def initialize_display(device):
    import pygame as pg
    from kruxsim import devices

    pg.display.set_mode(
        devices.WINDOW_SIZES.get(device, devices.WINDOW_SIZES[devices.AMIGO]),
        pg.SCALED,
        32,
    )
