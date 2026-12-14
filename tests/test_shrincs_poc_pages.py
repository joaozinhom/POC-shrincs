from types import SimpleNamespace
import sys

import pytest

from shrincs_poc.hardware import (
    KEY_ACTIONS,
    MockInput,
    dispatch_touch,
    menu_row_index,
    window_to_lcd,
)
from shrincs_poc.pages import (
    MENU_CONTINUE,
    MENU_EXIT,
    MENU_SHUTDOWN,
    Home,
    Login,
    Menu,
    MessageSource,
    Preview,
    Sign,
)
from shrincs_poc.qr_decoder import install_qr_decoder
from shrincs_poc.ui_tree import (
    HOME_LABELS,
    LOGIN_LABELS,
    MESSAGE_SOURCE_LABELS,
    SIGN_LABELS,
)


def _create_page_stub(mocker, actions, running=True):
    page = mocker.Mock()
    page.app.running = running
    page.ctx.input.next_action.side_effect = list(actions)
    return page


@pytest.mark.parametrize(
    "actions,expected_index,expected_result",
    [
        (["select"], 0, MENU_CONTINUE),
        (["next", "select"], 1, MENU_CONTINUE),
        (["previous", "select"], 2, MENU_CONTINUE),
        (["next", "next", "next", "select"], 0, MENU_CONTINUE),
        (["back"], 0, MENU_EXIT),
    ],
)
def test_menu_button_navigation_and_wraparound(mocker, actions, expected_index, expected_result):
    callbacks = [mocker.Mock(return_value=MENU_CONTINUE) for _ in range(3)]
    page = _create_page_stub(mocker, actions)
    menu = Menu(page, "Test", ("One", "Two", "Three"), callbacks)

    result = menu.run()

    assert result == expected_result
    if expected_result == MENU_CONTINUE:
        assert menu.selected == expected_index
        callbacks[expected_index].assert_called_once_with()
        page.ctx.display.clear.assert_called_once_with()


def test_menu_exception_in_callback_shows_error_instead_of_crashing(mocker):
    boom = RuntimeError("corrupt payload")
    failing_action = mocker.Mock(side_effect=boom)
    page = _create_page_stub(mocker, ["select"])
    menu = Menu(page, "Home", ("Broken",), [failing_action])

    result = menu.run()

    assert result == MENU_CONTINUE
    page.app.show_error.assert_called_once_with(boom)


def test_menu_returns_shutdown_when_app_stops_before_input(mocker):
    page = _create_page_stub(mocker, [], running=False)
    menu = Menu(page, "Home", ("Item",), [mocker.Mock()])

    assert menu.run() == MENU_SHUTDOWN


def test_menu_touch_out_of_bounds_is_ignored_until_valid_action(mocker):
    valid_cb = mocker.Mock(return_value=MENU_EXIT)
    page = _create_page_stub(mocker, [("touch", 99), ("touch", -1), ("touch", 0)])
    menu = Menu(page, "Home", ("Only",), [valid_cb])

    assert menu.run() == MENU_EXIT
    valid_cb.assert_called_once_with()


@pytest.mark.parametrize(
    "page_cls,expected_title,expected_labels",
    [
        (Login, "Login", LOGIN_LABELS),
        (Home, "Home", HOME_LABELS),
        (Sign, "Sign", SIGN_LABELS),
        (MessageSource, "Load message", MESSAGE_SOURCE_LABELS),
    ],
)
def test_pages_bind_expected_titles_and_shrincs_labels(mocker, page_cls, expected_title, expected_labels):
    ctx = mocker.Mock()
    app = mocker.Mock()
    page = page_cls(ctx, app)

    assert page.menu.title == expected_title
    assert page.menu.labels == expected_labels
    assert len(page.menu.actions) == len(expected_labels)


def test_preview_page_shows_all_navigation_trees(mocker):
    ctx = mocker.Mock()
    app = mocker.Mock()
    preview = Preview(ctx, app)

    assert preview.menu.back_index == 4
    preview.menu.actions[0]()
    preview.menu.actions[1]()
    preview.menu.actions[2]()
    preview.menu.actions[3]()
    preview.menu.actions[4]()

    assert app.show_tree.call_args_list == [
        mocker.call("Login", LOGIN_LABELS),
        mocker.call("Home", HOME_LABELS),
        mocker.call("Sign", SIGN_LABELS),
        mocker.call("Load message", MESSAGE_SOURCE_LABELS),
    ]
    app.show_login.assert_called_once_with()


@pytest.mark.parametrize(
    "pos,viewport,lcd_size,expected",
    [
        ((0, 0), (0, 0, 240, 320), (240, 320), (0, 0)),
        ((120, 160), (0, 0, 240, 320), (240, 320), (120, 160)),
        ((240, 320), (0, 0, 240, 320), (240, 320), None),
        ((9, 10), (10, 10, 200, 300), (200, 300), None),
        ((110, 160), (10, 10, 200, 300), (100, 150), (50, 75)),
    ],
)
def test_window_to_lcd_bounds_and_scaling(pos, viewport, lcd_size, expected):
    assert window_to_lcd(pos, viewport, lcd_size) == expected


@pytest.mark.parametrize(
    "y,expected",
    [(0, None), (39, None), (40, 0), (69, 0), (70, 1), (99, 1), (100, None)],
)
def test_menu_row_index_boundary_conditions(y, expected):
    bounds = [(40, 70), (70, 100)]
    assert menu_row_index(y, bounds) == expected


def test_dispatch_touch_respects_viewport_collision(mocker):
    viewport = mocker.Mock()
    viewport.collidepoint.return_value = False
    input_device = mocker.Mock()

    assert dispatch_touch((5, 5), viewport, (240, 320), input_device) is False
    input_device.push_touch.assert_not_called()

    viewport.collidepoint.return_value = True
    assert dispatch_touch((50, 60), viewport, (240, 320), input_device) is True
    input_device.push_touch.assert_called_once_with(50, 60, viewport, (240, 320))


def test_mock_input_unknown_key_ignored_and_wait_for_button_returns_action():
    display = SimpleNamespace(menu_row_bounds=[(0, 50)])
    controls = MockInput("maixpy_amigo", display=display)
    controls.push_key(999999)
    assert controls.next_action() is None

    for keycode, action_name in KEY_ACTIONS.items():
        controls.push_key(keycode)
        assert controls.wait_for_button() == action_name


def test_qr_decoder_installs_opencv_shim_and_handles_payloads(mocker):
    assert install_qr_decoder() == "opencv"
    assert "pyzbar.pyzbar" in sys.modules

    detector = mocker.Mock()
    detector.detectAndDecode.return_value = ("ur:bytes/test-payload", None, None)
    mocker.patch("cv2.QRCodeDetector", return_value=detector)

    from pyzbar.pyzbar import decode

    dummy = mocker.Mock()
    dummy.convert.return_value = [[0]]
    results = decode(dummy)
    assert len(results) == 1
    assert results[0].data == b"ur:bytes/test-payload"
