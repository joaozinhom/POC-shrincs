import unittest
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

    def test_up_and_down_keys_select_krux_button_events(self):
        from shrincs_poc.hardware import MockInput

        controls = MockInput("maixpy_amigo")
        controls.push_key(1073741905)
        self.assertEqual(controls.next_action(), "next")
        controls.push_key(1073741906)
        self.assertEqual(controls.next_action(), "previous")
        controls.push_key(13)
        self.assertEqual(controls.next_action(), "select")


if __name__ == "__main__":
    unittest.main()
