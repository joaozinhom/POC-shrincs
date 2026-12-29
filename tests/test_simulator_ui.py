import importlib.util
import types
import unittest
import tomllib
from pathlib import Path
from unittest import mock

from shrincs_poc.ui_tree import (
    HOME_LABELS,
    KEYGEN_PROFILE_LABELS,
    LOGIN_LABELS,
    MESSAGE_SOURCE_LABELS,
    SIGN_LABELS,
    SIGN_MODE_LABELS,
)

KRUX_DEVICE_CONSTANTS = {
    "AMIGO": "maixpy_amigo",
    "M5STICKV": "maixpy_m5stickv",
    "PC": "maixpy_pc",
    "DOCK": "maixpy_dock",
    "YAHBOOM": "maixpy_yahboom",
    "CUBE": "maixpy_cube",
    "WONDER_MV": "maixpy_wonder_mv",
    "WONDER_K": "maixpy_wonder_k",
    "TZT": "maixpy_tzt",
    "EMBEDFIRE": "maixpy_embed_fire",
}

EXPECTED_DEVICE_CONSTANTS = {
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
                "Public key",
                "Sign",
                "Verify signature",
                "Shutdown",
            ),
        )

    def test_sign_menu_is_shrincs_message_hybrid_p521_then_back(self):
        self.assertEqual(SIGN_LABELS, ("SHRINCS Message", "SHRINCS + P-521", "Back"))

    def test_keygen_profile_menu_labels_and_callbacks(self):
        from shrincs_poc.pages import KeygenProfile

        self.assertEqual(
            KEYGEN_PROFILE_LABELS,
            ("Standard (2^40 SL)", "Pruned Top-1 (2^31)", "Back"),
        )

        app = mock.Mock()
        app.running = True
        app.create_key_standard.return_value = 1
        app.create_key_pruned_top1.return_value = 1
        app.show_login.return_value = 0

        page = KeygenProfile(mock.Mock(), app)
        page.ctx.input.next_action.side_effect = ["select"]
        self.assertEqual(page.run(), 1)
        app.create_key_standard.assert_called_once()

        page = KeygenProfile(mock.Mock(), app)
        page.ctx.input.next_action.side_effect = ["next", "select"]
        self.assertEqual(page.run(), 1)
        app.create_key_pruned_top1.assert_called_once()

    def test_sign_mode_menu_labels_and_stateful_disable_behavior(self):
        from shrincs_poc.pages import SignMode

        self.assertEqual(
            SIGN_MODE_LABELS,
            ("Stateful (BXMSS-8)", "Stateless (SLH-DSA)", "Back"),
        )

        app = mock.Mock()
        app.running = True
        app.can_sign_stateful.return_value = True
        app.select_sign_stateful.return_value = 0
        app.select_sign_stateless.return_value = 0
        app.show_sign.return_value = 0

        page = SignMode(mock.Mock(), app)
        page.ctx.input.next_action.side_effect = ["select"]
        self.assertEqual(page.run(), 0)
        app.select_sign_stateful.assert_called_once()

        page = SignMode(mock.Mock(), app)
        page.ctx.input.next_action.side_effect = ["next", "select"]
        self.assertEqual(page.run(), 0)
        app.select_sign_stateless.assert_called_once()

        # When stateful is disallowed, Stateful callback must be None (disabled)
        app.can_sign_stateful.return_value = False
        app.select_sign_stateful.reset_mock()
        page_ro = SignMode(mock.Mock(), app)
        self.assertIsNone(page_ro.menu.actions[0])
        page_ro.ctx.input.next_action.side_effect = ["select"]
        self.assertEqual(page_ro.run(), 0)
        app.select_sign_stateful.assert_not_called()

    def test_sign_menu_message_hybrid_and_back_still_work(self):
        from shrincs_poc.pages import Sign

        def page_with(actions):
            app = mock.Mock()
            app.running = True
            app.sign_shrincs_message.return_value = 0
            app.sign_hybrid_p521.return_value = 0
            app.show_home.return_value = 0
            page = Sign(mock.Mock(), app)
            page.ctx.input.next_action.side_effect = actions
            return page, app

        page, app = page_with(["select"])
        self.assertEqual(page.run(), 0)
        app.sign_shrincs_message.assert_called_once()
        app.sign_hybrid_p521.assert_not_called()

        page, app = page_with(["next", "select"])
        self.assertEqual(page.run(), 0)
        app.sign_hybrid_p521.assert_called_once()

        page, app = page_with(["back"])
        self.assertEqual(page.run(), 1)
        app.sign_shrincs_message.assert_not_called()
        app.show_home.assert_not_called()

    def test_every_cli_device_name_maps_to_a_real_krux_constant(self):
        from shrincs_poc.simulator import (
            DEVICE_CHOICES,
            DEVICE_CONSTANTS,
            resolve_device,
        )

        devices = types.SimpleNamespace(**KRUX_DEVICE_CONSTANTS)
        self.assertEqual(set(DEVICE_CHOICES), set(EXPECTED_DEVICE_CONSTANTS))
        self.assertEqual(DEVICE_CONSTANTS, EXPECTED_DEVICE_CONSTANTS)
        for name in DEVICE_CHOICES:
            self.assertEqual(
                resolve_device(devices, name),
                KRUX_DEVICE_CONSTANTS[EXPECTED_DEVICE_CONSTANTS[name]],
            )

    def test_unknown_device_raises_instead_of_falling_back_to_amigo(self):
        from shrincs_poc.simulator import resolve_device

        devices = types.SimpleNamespace(**KRUX_DEVICE_CONSTANTS)
        with self.assertRaises(ValueError):
            resolve_device(devices, "not-a-device")
        with self.assertRaises(ValueError):
            resolve_device(devices, "MAIXPY_AMIGO")

    def test_pc_is_accepted_by_both_launchers(self):
        from shrincs_poc.simulator import DEVICE_CHOICES, build_parser

        launch_path = Path(__file__).resolve().parents[1] / "simulator" / "launch.py"
        spec = importlib.util.spec_from_file_location("shrincs_launch", launch_path)
        launch = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launch)

        for build in (build_parser, launch.build_parser):
            parser = build()
            for name in ("pc", *DEVICE_CHOICES):
                self.assertEqual(parser.parse_args(["--device", name]).device, name)

    def test_message_menu_matches_krux_source_selection_flow(self):
        self.assertEqual(
            MESSAGE_SOURCE_LABELS,
            ("Load from camera", "Load from SD card", "Test overflow msg", "Back"),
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

        self.assertEqual(
            window_to_lcd((240, 384), (0, 0, 480, 768), (240, 320)), (120, 160)
        )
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
