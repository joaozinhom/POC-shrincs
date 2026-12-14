from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
EMULATOR = ROOT / "emulator"


class EmulatorAssetGuardrailTests(unittest.TestCase):
    def test_resc_scripts_have_no_wall_clock_sleep_or_host_uart_tx_enable(self):
        scripts = sorted((EMULATOR / "renode/scripts").glob("*.resc"))
        self.assertGreaterEqual(len(scripts), 5)
        for script in scripts:
            text = script.read_text(encoding="utf-8")
            self.assertNotIn("time.sleep", text, f"wall-clock sleep in {script.name}")
            self.assertNotIn(
                "WriteDoubleWord 0x8 0x1",
                text,
                f"host UART TX enable bypass in {script.name}",
            )
            self.assertIn("SetSerialExecution True", text, f"missing serial execution in {script.name}")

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
        self.assertIn("K210Sysctl @ sysbus 0x50440000", repl)
        self.assertIn("K210Sha256 @ sysbus 0x502C0000", repl)

    def test_k210_sha256_model_does_not_bypass_to_host_crypto_library(self):
        cs = (EMULATOR / "renode/peripherals/K210Sha256.cs").read_text(encoding="utf-8")
        self.assertNotIn("System.Security.Cryptography", cs)
        self.assertIn("CompressBlock", cs)
        self.assertIn("SysctlShaBit = 26", cs)

    def test_strict_unhandled_access_enabled_for_wp1_and_sha256_scripts(self):
        for name in ("k210_wp1.resc", "k210_sha256.resc"):
            text = (EMULATOR / "renode/scripts" / name).read_text(encoding="utf-8")
            self.assertIn("sysbus UnhandledAccessBehaviour ThrowException", text)

    def test_gitignore_protects_traces_snapshots_and_artifacts(self):
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("emulator/tests/out/", gitignore)
        self.assertIn("emulator/artifacts/", gitignore)
        self.assertIn("*.save", gitignore)
        self.assertIn("*.tr", gitignore)


if __name__ == "__main__":
    unittest.main()
