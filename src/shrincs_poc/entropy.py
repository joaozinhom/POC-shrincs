"""Krux-compatible multi-frame camera entropy capture and validation.

Mirrors krux/src/krux/pages/capture_entropy.py thresholds:
  - INSUFFICIENT_SHANNONS_ENTROPY_TH = 3.0 bits/pixel (over 16-bit RGB565 pixels)
  - INSUFFICIENT_VARIANCE_TH = 5 (RMS deviation across color channels)
  - POOR_VARIANCE_TH = 10
  - SHA-256 computed in 128-byte chunks matching capture_entropy.py:227-233
"""

from collections import Counter
from dataclasses import dataclass
import hashlib
import math
import secrets

POOR_VARIANCE_TH = 10
INSUFFICIENT_VARIANCE_TH = 5
INSUFFICIENT_SHANNONS_ENTROPY_TH = 3.0

ENTROPY_INSUFFICIENT = "Insufficient!"
ENTROPY_POOR = "Poor!"
ENTROPY_GOOD = "Good"


class InsufficientEntropyError(ValueError):
    pass


@dataclass
class FrameEntropyResult:
    digest: bytes
    shannon_bits_per_px: float
    total_bits: int
    stdev_index: int
    level: str
    source: str
    num_pixels: int


def shannon_entropy_bits_per_pixel(frame_bytes: bytes) -> float:
    """Compute Shannon entropy in bits per 16-bit pixel (matching shannon.entropy_img16b)."""
    n_pixels = len(frame_bytes) // 2
    if n_pixels == 0:
        return 0.0
    counts = Counter(
        (frame_bytes[i], frame_bytes[i + 1]) for i in range(0, n_pixels * 2, 2)
    )
    entropy = 0.0
    inv_n = 1.0 / n_pixels
    for count in counts.values():
        p = count * inv_n
        entropy -= p * math.log2(p)
    return entropy


def pixel_stdev_index(frame_bytes: bytes) -> int:
    """Compute RMS pixel standard deviation across RGB565 channels (scaled 0..100)."""
    n_pixels = len(frame_bytes) // 2
    if n_pixels == 0:
        return 0
    r_vals = []
    g_vals = []
    b_vals = []
    for i in range(0, n_pixels * 2, 2):
        px = (frame_bytes[i] << 8) | frame_bytes[i + 1]
        r_vals.append(((px >> 11) & 0x1F) * (100.0 / 31.0))
        g_vals.append(((px >> 5) & 0x3F) * (100.0 / 63.0))
        b_vals.append((px & 0x1F) * (100.0 / 31.0))

    def _stdev(vals: list[float]) -> float:
        mean = sum(vals) / len(vals)
        var = sum((v - mean) ** 2 for v in vals) / len(vals)
        return math.sqrt(var)

    stds = (_stdev(r_vals), _stdev(g_vals), _stdev(b_vals))
    rms = math.sqrt(sum(s * s for s in stds) / 3.0)
    return int(rms)


def evaluate_frame_entropy(
    frame_bytes: bytes, source: str = "camera"
) -> FrameEntropyResult:
    """Validate frame entropy against Krux thresholds and return its 32-byte SHA-256."""
    n_pixels = len(frame_bytes) // 2
    shannon_bpx = shannon_entropy_bits_per_pixel(frame_bytes)
    stdev_idx = pixel_stdev_index(frame_bytes)

    if (
        shannon_bpx < INSUFFICIENT_SHANNONS_ENTROPY_TH
        or stdev_idx <= INSUFFICIENT_VARIANCE_TH
    ):
        raise InsufficientEntropyError(
            f"Insufficient frame entropy: shannon={shannon_bpx:.2f} bits/px, stdev={stdev_idx}"
        )

    level = ENTROPY_GOOD if stdev_idx > POOR_VARIANCE_TH else ENTROPY_POOR

    # Match Krux capture_entropy.py 128-byte chunked SHA-256 update
    hasher = hashlib.sha256()
    for off in range(0, len(frame_bytes), 128):
        hasher.update(frame_bytes[off : off + 128])

    return FrameEntropyResult(
        digest=hasher.digest(),
        shannon_bits_per_px=shannon_bpx,
        total_bits=int(shannon_bpx * n_pixels),
        stdev_index=stdev_idx,
        level=level,
        source=source,
        num_pixels=n_pixels,
    )


def capture_camera_frame_bytes(
    camera=None, width: int = 40, height: int = 30
) -> tuple[bytes, str]:
    """Capture a 16-bit RGB565 frame from Krux camera if active, else CSPRNG simulator sensor."""
    if camera is not None and hasattr(camera, "snapshot"):
        try:
            img = camera.snapshot()
            if img is not None and hasattr(img, "to_bytes"):
                raw = img.to_bytes()
                if len(raw) >= 64:
                    return bytes(raw), "camera"
        except Exception:
            pass
    # Fallback in headless / no-webcam simulator: 16-bit RGB565 buffer from OS CSPRNG
    return secrets.token_bytes(width * height * 2), "sim_sensor_csprng"
