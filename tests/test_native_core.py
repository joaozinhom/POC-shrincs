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
    output = tmp_path_factory.mktemp("native-core") / "libshrincs_core.dylib"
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


def test_f_matches_shrincs_sha256_input_format(native_core):
    sha256_callback = ctypes.CFUNCTYPE(
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8),
    )

    def sha256(_context, data, data_len, output):
        digest = hashlib.sha256(ctypes.string_at(data, data_len)).digest()
        ctypes.memmove(output, digest, len(digest))
        return 0

    callback = sha256_callback(sha256)
    f = native_core.shrincs_f
    f.argtypes = [
        sha256_callback,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    f.restype = ctypes.c_int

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
    result = pack(address, 7, 0x0102030405060708, 16, 0x11223344, 0x55667788, 0x99AABBCC)
    expected = bytes.fromhex(
        "07 0102030405060708 10 11223344 55667788 99aabbcc"
    )
    assert result == 0
    assert bytes(address) == expected
    assert pack(address, 7, 0, 7, 0, 0, 0) != 0
