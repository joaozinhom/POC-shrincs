import sys
import types


def install_qr_decoder():
    def decode(image):
        import cv2
        import numpy as np

        if hasattr(image, "convert"):
            image = np.asarray(image.convert("RGB"))
        else:
            image = np.asarray(image)
        data, _, _ = cv2.QRCodeDetector().detectAndDecode(image)
        return [types.SimpleNamespace(data=data.encode())] if data else []

    pyzbar = types.ModuleType("pyzbar")
    pyzbar.__path__ = []
    pyzbar_api = types.ModuleType("pyzbar.pyzbar")
    pyzbar_api.decode = decode
    sys.modules["pyzbar"] = pyzbar
    sys.modules["pyzbar.pyzbar"] = pyzbar_api
    return "opencv"
