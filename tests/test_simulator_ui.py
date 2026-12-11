import unittest
import tomllib
from pathlib import Path
from unittest import mock

from shrincs_poc.ui_tree import HOME_LABELS, LOGIN_LABELS, MESSAGE_SOURCE_LABELS, SIGN_LABELS


class SimulatorUiTests(unittest.TestCase):
    def test_login_menu_keeps_only_shrincs_workflows(self):
        self.assertEqual(
            LOGIN_LABELS,
            (
                "Load SHRINCS key",
                "Create SHRINCS key",
                "Verify signature",
                "UI preview (no key)",
                "Shutdown",
            ),
        )

    def test_home_menu_follows_krux_slots_with_only_shrincs_backup_and_signing(self):
        self.assertEqual(
            HOME_LABELS,
            (
                "Backup SHRINCS key",
                "Extended Public Key",
                "Wallet",
                "Address",
                "Sign",
                "Shutdown",
            ),
        )

    def test_sign_menu_uses_krux_message_submenu(self):
        self.assertEqual(SIGN_LABELS, ("PSBT", "Message", "Back"))

    def test_message_menu_matches_krux_source_selection_flow(self):
        self.assertEqual(
            MESSAGE_SOURCE_LABELS,
            ("Load from camera", "Load from SD card", "Back"),
        )

    def test_selecting_disabled_menu_item_does_not_invoke_callback(self):
        from shrincs_poc.pages import Menu

        page = mock.Mock()
        page.app.running = True
        page.ctx.input.next_action.side_effect = ["select"]
        menu = Menu(page, "Home", ["Disabled"], [None])

        self.assertEqual(menu.run(), 0)
        page.app.unavailable.assert_not_called()

    def test_touching_a_menu_row_selects_that_visible_item(self):
        from shrincs_poc.pages import Menu

        page = mock.Mock()
        page.app.running = True
        page.ctx.input.next_action.return_value = ("touch", 1)
        first_action = mock.Mock(return_value=0)
        second_action = mock.Mock(return_value=1)
        menu = Menu(page, "Home", ["First", "Second"], [first_action, second_action])

        self.assertEqual(menu.run(), 1)
        first_action.assert_not_called()
        second_action.assert_called_once()

    def test_touching_outside_the_lcd_does_not_count_as_menu_input(self):
        from shrincs_poc.hardware import MockInput
        from types import SimpleNamespace

        display = SimpleNamespace(menu_row_bounds=[(40, 70)])
        controls = MockInput("maixpy_amigo", display=display)
        controls.push_touch(-1, 0, (320, 480), (320, 480))

        self.assertIsNone(controls.next_action())

    def test_mock_input_maps_click_to_displayed_menu_row(self):
        from types import SimpleNamespace

        from shrincs_poc.hardware import MockInput

        display = SimpleNamespace(menu_row_bounds=[(40, 70), (70, 100)])
        controls = MockInput("maixpy_amigo", display=display)
        controls.push_touch(100, 80, (0, 0, 240, 320), (240, 320))

        self.assertEqual(controls.next_action(), ("touch", 1))

    def test_up_and_down_keys_select_krux_button_events(self):
        from shrincs_poc.simulator import SimulatorApp

        app = SimulatorApp.__new__(SimulatorApp)
        app.ctx = mock.Mock()
        buttons = mock.Mock()
        app.handle_key_event(1073741905, buttons)
        app.handle_key_event(1073741906, buttons)
        app.handle_key_event(13, buttons)

        self.assertTrue(buttons.buttons_control.page_event_flag)
        self.assertTrue(buttons.buttons_control.page_prev_event_flag)
        self.assertTrue(buttons.buttons_control.enter_event_flag)

    def test_mock_input_turns_physical_keys_into_menu_actions(self):
        from types import SimpleNamespace

        from shrincs_poc.hardware import MockInput

        controls = MockInput(
            "maixpy_amigo", display=SimpleNamespace(menu_row_bounds=[])
        )
        controls.push_key(13)
        self.assertEqual(controls.next_action(), "select")
        controls.push_key(1073741905)
        self.assertEqual(controls.next_action(), "next")

    def test_sequence_action_parses_touch_coordinates_and_button_names(self):
        from types import SimpleNamespace

        from shrincs_poc.hardware import MockInput

        display = SimpleNamespace(
            menu_row_bounds=[(0, 60), (60, 120), (120, 180), (180, 240), (240, 300)]
        )
        controls = MockInput("maixpy_amigo", display=display)
        board = {"lcd": {"width": 480, "height": 320}}

        touch = SimpleNamespace(touch_pos=("240", "250"), key=None)
        self.assertEqual(controls.sequence_action(touch, board), ("touch", 4))

        key = SimpleNamespace(touch_pos=None, key="BUTTON_A")
        self.assertEqual(controls.sequence_action(key, board), "select")

    def test_simulator_key_mapping_matches_krux_button_mapping(self):
        from shrincs_poc.hardware import KEY_ACTIONS

        self.assertEqual(
            KEY_ACTIONS,
            {
                13: "select",
                1073741905: "next",
                1073741906: "previous",
                1073741904: "back",
                27: "back",
            },
        )

    def test_touch_coordinates_map_to_centered_portrait_lcd(self):
        from shrincs_poc.hardware import window_to_lcd

        self.assertEqual(window_to_lcd((240, 384), (0, 0, 480, 768), (240, 320)), (120, 160))
        self.assertEqual(window_to_lcd((0, 0), (0, 0, 480, 768), (240, 320)), (0, 0))
        self.assertIsNone(window_to_lcd((-1, 0), (0, 0, 480, 768), (240, 320)))

    def test_touch_click_returns_a_menu_row_action(self):
        from types import SimpleNamespace

        from shrincs_poc.hardware import MockInput

        display = SimpleNamespace(menu_row_bounds=[(40, 70), (70, 100)])
        controls = MockInput("maixpy_amigo", display=display)
        controls.push_touch(100, 50, (0, 0, 240, 320), (240, 320))

        self.assertEqual(controls.next_action(), ("touch", 0))

    def test_simulator_dependencies_cover_imports_from_krux_mocks(self):
        project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
        dependencies = {item.split(">=")[0].lower() for item in project["dependencies"]}

        self.assertIn("pyqrcode", dependencies)
        self.assertIn("pycryptodome", dependencies)
        self.assertIn("opencv-python-headless", dependencies)
        self.assertNotIn("pyzbar", dependencies)

    def test_pygame_keydown_updates_krux_button_event_flags(self):
        from types import SimpleNamespace

        from shrincs_poc.simulator import SimulatorApp

        app = SimulatorApp.__new__(SimulatorApp)
        app.ctx = mock.Mock()
        buttons = SimpleNamespace(
            buttons_control=SimpleNamespace(
                enter_event_flag=False,
                page_event_flag=False,
                page_prev_event_flag=False,
            )
        )
        app.handle_key_event(13, buttons)
        self.assertTrue(buttons.buttons_control.enter_event_flag)
        app.handle_key_event(1073741905, buttons)
        self.assertTrue(buttons.buttons_control.page_event_flag)
        app.handle_key_event(1073741906, buttons)
        self.assertTrue(buttons.buttons_control.page_prev_event_flag)


    def test_simulator_uses_opencv_qr_decoder_without_native_zbar(self):
        from shrincs_poc.qr_decoder import install_qr_decoder

        self.assertEqual(install_qr_decoder(), "opencv")
        from pyzbar.pyzbar import decode

        image = __import__("numpy").zeros((32, 32, 3), dtype="uint8")
        self.assertEqual(decode(image), [])


if __name__ == "__main__":
    unittest.main()
