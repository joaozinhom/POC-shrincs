import time

from .ui_tree import HOME_LABELS, LOGIN_LABELS, MESSAGE_SOURCE_LABELS, SIGN_LABELS


MENU_CONTINUE = 0
MENU_EXIT = 1
MENU_SHUTDOWN = 2


class Menu:
    def __init__(self, page, title, labels, actions, back_index=None):
        self.page = page
        self.title = title
        self.labels = labels
        self.actions = actions
        self.back_index = back_index
        self.selected = 0

    def run(self):
        while self.page.app.running:
            self.page.app.draw_menu(self.title, self.labels, self.selected)
            action = self.page.ctx.input.next_action()
            if action is None:
                time.sleep(0.01)
                continue
            if action == "next":
                self.selected = (self.selected + 1) % len(self.labels)
            elif action == "previous":
                self.selected = (self.selected - 1) % len(self.labels)
            elif action == "back":
                return MENU_EXIT
            elif isinstance(action, tuple) and action[0] == "touch":
                _, selected = action
                if selected is not None and 0 <= selected < len(self.labels):
                    self.selected = selected
                    return self._select()
            elif action == "select":
                return self._select()
        return MENU_SHUTDOWN

    def _select(self):
        callback = self.actions[self.selected]
        if callback is not None:
            try:
                self.page.ctx.display.clear()
                result = callback()
                return MENU_CONTINUE if result is None else result
            except Exception as error:
                self.page.app.show_error(error)
        return MENU_CONTINUE


class Page:
    def __init__(self, ctx, app):
        self.ctx = ctx
        self.app = app
        self.menu = None

    def run(self):
        return self.menu.run()


class Login(Page):
    def __init__(self, ctx, app):
        super().__init__(ctx, app)
        self.menu = Menu(
            self,
            "Login",
            LOGIN_LABELS,
            [
                self.app.unavailable,
                self.app.unavailable,
                self.app.unavailable,
                self.app.show_preview,
                self.app.shutdown,
            ],
        )


class Home(Page):
    def __init__(self, ctx, app):
        super().__init__(ctx, app)
        self.menu = Menu(
            self,
            "Home",
            HOME_LABELS,
            [
                self.app.unavailable,
                self.app.unavailable,
                self.app.unavailable,
                self.app.unavailable,
                self.app.show_sign,
                self.app.shutdown,
            ],
        )


class Sign(Page):
    def __init__(self, ctx, app):
        super().__init__(ctx, app)
        self.menu = Menu(
            self,
            "Sign",
            SIGN_LABELS,
            [self.app.show_message_source, self.app.show_home],
            back_index=1,
        )


class MessageSource(Page):
    def __init__(self, ctx, app):
        super().__init__(ctx, app)
        self.menu = Menu(
            self,
            "Load message",
            MESSAGE_SOURCE_LABELS,
            [self.app.unavailable, self.app.unavailable, self.app.show_sign],
            back_index=2,
        )


class Preview(Page):
    def __init__(self, ctx, app):
        super().__init__(ctx, app)
        labels = ("Login", "Home", "Sign", "Message input", "Back")
        actions = [
            lambda: self.app.show_tree("Login", LOGIN_LABELS),
            lambda: self.app.show_tree("Home", HOME_LABELS),
            lambda: self.app.show_tree("Sign", SIGN_LABELS),
            lambda: self.app.show_tree("Load message", MESSAGE_SOURCE_LABELS),
            self.app.show_login,
        ]
        self.menu = Menu(self, "UI preview only", labels, actions, back_index=4)
