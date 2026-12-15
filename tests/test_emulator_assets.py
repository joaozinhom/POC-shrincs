import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
EMULATOR = ROOT / "emulator"

EXPECTED_PERIPHERALS = (
    "K210Sysctl.cs",
    "K210Sha256.cs",
    "K210Aes.cs",
    "K210Fpioa.cs",
    "K210Gpiohs.cs",
    "K210Gpio.cs",
    "K210Rtc.cs",
    "K210Wdt.cs",
    "K210Timer.cs",
    "K210Uart.cs",
    "K210Dmac.cs",
    "K210Spi.cs",
    "K210W25qxxFlash.cs",
    "K210SdCard.cs",
    "K210Lcd.cs",
)

STRICT_UNHANDLED_SCRIPTS = (
    "k210_wp1.resc",
    "k210_sha256.resc",
    "k210_wp2.resc",
    "k210_wp3.resc",
    "k210_wp4_boot_a.resc",
    "k210_wp4_fallback_b.resc",
    "k210_wp4_corrupt_both.resc",
    "k210_wp5_bench.resc",
    "k210_shrincs_rpc.resc",
)


class EmulatorAssetGuardrailTests(unittest.TestCase):
    def test_resc_scripts_have_no_wall_clock_sleep_or_host_uart_tx_enable(self):
        scripts = sorted((EMULATOR / "renode/scripts").glob("*.resc"))
        self.assertGreaterEqual(len(scripts), 11)
        for script in scripts:
            text = script.read_text(encoding="utf-8")
            self.assertNotIn("time.sleep", text, f"wall-clock sleep in {script.name}")
            self.assertNotIn(
                "WriteDoubleWord 0x8 0x1",
                text,
                f"host UART TX enable bypass in {script.name}",
            )
            self.assertIn(
                "SetSerialExecution True",
                text,
                f"missing serial execution in {script.name}",
            )

    def test_k210_soc_platform_enforces_real_sram_aliases_and_no_zero_mapping(self):
        repl = (EMULATOR / "renode/platforms/k210_soc.repl").read_text(encoding="utf-8")
        self.assertIn("sysbus 0x80000000", repl)
        self.assertIn("sysbus 0x40000000", repl)
        self.assertIn("size: 0x600000", repl)
        self.assertIn("sysbus 0x80600000", repl)
        self.assertIn("sysbus 0x40600000", repl)
        self.assertIn("size: 0x200000", repl)
        self.assertIn("sysbus 0x88000000", repl)
        self.assertNotIn("sysbus 0x0\n", repl)
        self.assertIn("frequency: 8000000", repl)
        for decl in (
            "K210Sysctl @ sysbus 0x50440000",
            "K210Sha256 @ sysbus 0x502C0000",
            "K210Aes @ sysbus 0x50450000",
            "K210Fpioa @ sysbus 0x502B0000",
            "K210Gpiohs @ sysbus 0x38001000",
            "K210Gpio @ sysbus 0x50200000",
            "K210Rtc @ sysbus 0x50460000",
            "K210Dmac @ sysbus 0x50000000",
            "K210Spi @ sysbus 0x52000000",
            "K210Spi @ sysbus 0x53000000",
            "K210Spi @ sysbus 0x54000000",
        ):
            self.assertIn(decl, repl)

    def test_k210_amigo_board_wires_flash_sdcard_and_lcd(self):
        repl = (EMULATOR / "renode/platforms/k210_amigo.repl").read_text(
            encoding="utf-8"
        )
        self.assertIn('using "./k210_soc.repl"', repl)
        self.assertIn("K210W25qxxFlash", repl)
        self.assertIn("controller: spi3", repl)
        self.assertIn("K210SdCard", repl)
        self.assertIn("controller: spi1", repl)
        self.assertIn("K210Lcd", repl)
        self.assertIn("controller: spi0", repl)
        self.assertIn("gpiohs: gpiohs", repl)
        self.assertIn("dcPin: 2", repl)

    def test_all_expected_custom_k210_peripherals_exist(self):
        periph_dir = EMULATOR / "renode/peripherals"
        for filename in EXPECTED_PERIPHERALS:
            self.assertTrue((periph_dir / filename).is_file(), f"missing {filename}")

    def test_crypto_peripherals_do_not_bypass_to_host_crypto_library(self):
        sha_cs = (EMULATOR / "renode/peripherals/K210Sha256.cs").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("System.Security.Cryptography", sha_cs)
        self.assertIn("CompressBlock", sha_cs)
        self.assertIn("SysctlShaBit = 26", sha_cs)

        aes_cs = (EMULATOR / "renode/peripherals/K210Aes.cs").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("System.Security.Cryptography", aes_cs)
        self.assertIn("EncryptBlock", aes_cs)
        self.assertIn("Gf128Mul", aes_cs)

    def test_strict_unhandled_access_enabled_for_wp1_through_wp5_scripts(self):
        for name in STRICT_UNHANDLED_SCRIPTS:
            text = (EMULATOR / "renode/scripts" / name).read_text(encoding="utf-8")
            self.assertIn(
                "sysbus UnhandledAccessBehaviour ThrowException",
                text,
                f"missing strict unhandled-access check in {name}",
            )

    def test_benchmark_json_schemas_are_valid_json(self):
        for name in ("manifest.schema.json", "calibration.schema.json"):
            schema_path = EMULATOR / "benchmarks/schemas" / name
            parsed = json.loads(schema_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed.get("type"), "object")

    def test_gitignore_protects_traces_snapshots_and_artifacts(self):
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("emulator/tests/out/", gitignore)
        self.assertIn("emulator/artifacts/", gitignore)
        self.assertIn("*.save", gitignore)
        self.assertIn("*.tr", gitignore)


if __name__ == "__main__":
    unittest.main()
