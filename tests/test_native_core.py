import ctypes
import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORE_SOURCE = ROOT / "src/shrincs_core/primitives.c"


@pytest.fixture(scope="module")
def native_core(tmp_path_factory):
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    output = tmp_path_factory.mktemp("native-core") / f"libshrincs_core{ext}"
    command = [
        "cc",
        "-std=c99",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fPIC",
        "-dynamiclib" if sys.platform == "darwin" else "-shared",
        str(CORE_SOURCE),
        "-o",
        str(output),
    ]
    subprocess.run(command, check=True, capture_output=True, text=True)
    return ctypes.CDLL(str(output))


def byte_buffer(data):
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)


SHA256_CALLBACK = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_uint8),
)


def shrincs_f(native_core, sha256):
    function = native_core.shrincs_f
    function.argtypes = [
        SHA256_CALLBACK,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    function.restype = ctypes.c_int
    return function


def sha256_callback(seen=None, fail=False):
    def sha256(_context, data, data_len, output):
        if seen is not None:
            seen.append(ctypes.string_at(data, data_len))
        if fail:
            return 1
        digest = hashlib.sha256(ctypes.string_at(data, data_len)).digest()
        ctypes.memmove(output, digest, len(digest))
        return 0

    return SHA256_CALLBACK(sha256)


def test_f_matches_shrincs_sha256_input_format(native_core):
    seen = []
    callback = sha256_callback(seen=seen)
    f = shrincs_f(native_core, callback)

    pk_seed = bytes(range(16))
    address = bytes(range(9)) + bytes([0]) + bytes(range(10, 22))
    message = bytes(range(240, 256))
    output = (ctypes.c_uint8 * 16)()

    result = f(
        callback,
        None,
        byte_buffer(pk_seed),
        byte_buffer(address),
        byte_buffer(message),
        output,
    )

    expected = hashlib.sha256(pk_seed + bytes(48) + address + message).digest()[:16]
    assert result == 0
    assert bytes(output) == expected
    assert seen == [pk_seed + bytes(48) + address + message]


def test_f_repeated_calls_after_intermediate_clear_still_match_expected_hash(
    native_core,
):
    seen = []
    callback = sha256_callback(seen=seen)
    f = shrincs_f(native_core, callback)

    cases = [
        (
            bytes(range(16)),
            bytes(range(9)) + bytes([0]) + bytes(range(10, 22)),
            bytes(range(240, 256)),
        ),
        (
            bytes(reversed(range(16))),
            bytes(range(9)) + bytes([3]) + bytes(range(10, 22)),
            bytes(range(16)),
        ),
        (
            bytes(range(16, 32)),
            bytes(range(9)) + bytes([16]) + bytes(range(10, 22)),
            b"0123456789abcdef",
        ),
    ]

    for pk_seed, address, message in cases:
        output = (ctypes.c_uint8 * 16)()
        result = f(
            callback,
            None,
            byte_buffer(pk_seed),
            byte_buffer(address),
            byte_buffer(message),
            output,
        )
        expected = hashlib.sha256(pk_seed + bytes(48) + address + message).digest()[:16]
        assert result == 0
        assert bytes(output) == expected
        assert seen[-1] == pk_seed + bytes(48) + address + message


def test_f_returns_error_without_writing_output_on_hash_failure_or_bad_address(
    native_core,
):
    callback = sha256_callback(fail=True)
    f = shrincs_f(native_core, callback)
    pk_seed = bytes(range(16))
    address = bytes(range(9)) + bytes([0]) + bytes(range(10, 22))
    message = bytes(range(16))
    output = (ctypes.c_uint8 * 16)()
    output[:] = b"\xaa" * 16

    result = f(
        callback,
        None,
        byte_buffer(pk_seed),
        byte_buffer(address),
        byte_buffer(message),
        output,
    )

    assert result == -1
    assert bytes(output) == b"\xaa" * 16

    invalid_address = bytearray(address)
    invalid_address[9] = 1
    result = f(
        callback,
        None,
        byte_buffer(pk_seed),
        byte_buffer(bytes(invalid_address)),
        byte_buffer(message),
        output,
    )

    assert result == -1
    assert bytes(output) == b"\xaa" * 16


def test_address_pack_uses_big_endian_fields_and_rejects_unknown_type(native_core):
    pack = native_core.shrincs_address_pack
    pack.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint8,
        ctypes.c_uint64,
        ctypes.c_uint8,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    pack.restype = ctypes.c_int

    address = (ctypes.c_uint8 * 22)()
    result = pack(
        address, 7, 0x0102030405060708, 16, 0x11223344, 0x55667788, 0x99AABBCC
    )
    expected = bytes.fromhex("07 0102030405060708 10 11223344 55667788 99aabbcc")
    assert result == 0
    assert bytes(address) == expected
    assert pack(address, 7, 0, 7, 0, 0, 0) != 0


@pytest.mark.parametrize("address_type", [0, 1, 2, 3, 4, 5, 6, 16, 17, 18, 21, 22])
def test_address_pack_accepts_all_known_shrincs_types(native_core, address_type):
    pack = native_core.shrincs_address_pack
    pack.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint8,
        ctypes.c_uint64,
        ctypes.c_uint8,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    pack.restype = ctypes.c_int

    address = (ctypes.c_uint8 * 22)()
    assert pack(address, 1, 42, address_type, 1, 2, 3) == 0
    assert address[9] == address_type


@pytest.mark.parametrize("address_type", [7, 15, 19, 20, 23, 255])
def test_address_pack_rejects_unknown_shrincs_types(native_core, address_type):
    pack = native_core.shrincs_address_pack
    pack.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint8,
        ctypes.c_uint64,
        ctypes.c_uint8,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    pack.restype = ctypes.c_int

    address = (ctypes.c_uint8 * 22)()
    assert pack(address, 0, 0, address_type, 0, 0, 0) == -1


def test_address_pack_and_f_reject_null_pointers(native_core):
    pack = native_core.shrincs_address_pack
    pack.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint8,
        ctypes.c_uint64,
        ctypes.c_uint8,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    pack.restype = ctypes.c_int
    assert pack(None, 0, 0, 0, 0, 0, 0) == -1

    callback = sha256_callback()
    f = shrincs_f(native_core, callback)
    pk_seed = byte_buffer(bytes(range(16)))
    address = byte_buffer(bytes(range(9)) + bytes([0]) + bytes(range(10, 22)))
    message = byte_buffer(bytes(range(16)))
    output = (ctypes.c_uint8 * 16)()

    assert f(SHA256_CALLBACK(), None, pk_seed, address, message, output) == -1
    assert f(callback, None, None, address, message, output) == -1
    assert f(callback, None, pk_seed, None, message, output) == -1
    assert f(callback, None, pk_seed, address, None, output) == -1
    assert f(callback, None, pk_seed, address, message, None) == -1


@pytest.mark.parametrize("address_type", [1, 2, 4, 5, 6, 17, 18, 21, 22])
def test_f_rejects_non_f_address_types_without_touching_output(
    native_core, address_type
):
    callback = sha256_callback()
    f = shrincs_f(native_core, callback)
    pk_seed = byte_buffer(bytes(range(16)))
    address = byte_buffer(
        bytes(range(9)) + bytes([address_type]) + bytes(range(10, 22))
    )
    message = byte_buffer(bytes(range(16)))
    output = (ctypes.c_uint8 * 16)()
    output[:] = b"\x55" * 16

    assert f(callback, None, pk_seed, address, message, output) == -1
    assert bytes(output) == b"\x55" * 16
