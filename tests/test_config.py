import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from analyzer.cli import main
from analyzer.config import (
    AppConfig, ConfigError, _parse_toml_fallback, apply_env_overrides,
    config_from_dict, load_config, resolve_config,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_AUTH = ROOT / "sample_logs" / "auth.log"


class TestConfigLoading(unittest.TestCase):
    def test_example_toml_loads(self):
        config = load_config(ROOT / "config.example.toml")
        self.assertEqual(config.detector.brute_force_threshold, 5)
        self.assertEqual(config.database_path, "network-log-analyser.db")
        self.assertEqual(config.retention_days, 90)
        self.assertEqual(config.api_port, 8000)
        self.assertEqual(config.allowlisted_ips, ())

    def test_example_json_matches_toml(self):
        toml = load_config(ROOT / "config.example.toml")
        json_config = load_config(ROOT / "config.example.json")
        self.assertEqual(toml.detector, json_config.detector)
        self.assertEqual(toml.api_port, json_config.api_port)
        self.assertEqual(toml.retention_days, json_config.retention_days)

    def test_toml_fallback_parser(self):
        # The Python 3.10 path: sections, scalars, arrays, comments.
        data = _parse_toml_fallback(
            '# comment\n[detectors]\nbrute_force_threshold = 3\n'
            '[allowlist]\nips = ["192.168.1.0/24", "203.0.113.10"] # office\n'
            '[severity_weights]\nbrute_force = 1.5\n')
        config = config_from_dict(data)
        self.assertEqual(config.detector.brute_force_threshold, 3)
        self.assertEqual(config.allowlisted_ips,
                         ("192.168.1.0/24", "203.0.113.10"))
        self.assertEqual(config.severity_weights["brute_force"], 1.5)

    def test_defaults_without_file(self):
        config = resolve_config(environ={})
        self.assertEqual(config.detector.brute_force_threshold, 5)
        self.assertIsNone(config.database_path)
        self.assertEqual(config.api_host, "127.0.0.1")

    def test_flat_detector_keys_accepted(self):
        config = config_from_dict({"brute_force_threshold": 9})
        self.assertEqual(config.detector.brute_force_threshold, 9)

    def test_detector_config_merges_policy(self):
        config = config_from_dict({
            "allowlist": {"ips": ["192.168.1.0/24"]},
            "severity_weights": {"brute_force": 1.2},
        })
        detector = config.detector_config()
        self.assertEqual(detector.allowlisted_ips, ("192.168.1.0/24",))
        self.assertEqual(detector.severity_weights, {"brute_force": 1.2})


class TestConfigValidation(unittest.TestCase):
    def test_unknown_key_rejected(self):
        with self.assertRaises(ConfigError):
            config_from_dict({"detectorz": {}})

    def test_unknown_detector_key_rejected(self):
        with self.assertRaises(ConfigError):
            config_from_dict({"detectors": {"brute_force_threshld": 5}})

    def test_bad_cidr_rejected(self):
        with self.assertRaises(ConfigError):
            config_from_dict({"allowlist": {"ips": ["not-an-ip"]}})

    def test_unknown_rule_weight_rejected(self):
        with self.assertRaises(ConfigError):
            config_from_dict({"severity_weights": {"made_up_rule": 1.0}})

    def test_out_of_range_values_rejected(self):
        for data in (
                {"detectors": {"brute_force_threshold": 0}},
                {"detectors": {"business_start_hour": 24}},
                {"severity_weights": {"brute_force": 9}},
                {"storage": {"retention_days": 0}},
                {"api": {"port": 70000}},
                {"api": {"max_upload_bytes": 10}}):
            with self.assertRaises(ConfigError, msg=str(data)):
                config_from_dict(data)

    def test_missing_file_rejected(self):
        with self.assertRaises(ConfigError):
            load_config(ROOT / "does-not-exist.toml")

    def test_unsupported_extension_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            path.write_text("detectors: {}\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_invalid_json_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)


class TestEnvOverrides(unittest.TestCase):
    def test_env_overrides_apply(self):
        config = apply_env_overrides(AppConfig(), environ={
            "ANALYZER_DB": "/tmp/x.db", "ANALYZER_HOST": "0.0.0.0",
            "ANALYZER_PORT": "9000"})
        self.assertEqual(config.database_path, "/tmp/x.db")
        self.assertEqual(config.api_port, 9000)

    def test_bad_env_port_rejected(self):
        with self.assertRaises(ConfigError):
            apply_env_overrides(AppConfig(),
                                environ={"ANALYZER_PORT": "eighty"})

    def test_env_config_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps(
                {"detectors": {"brute_force_threshold": 7}}),
                encoding="utf-8")
            config = resolve_config(environ={"ANALYZER_CONFIG": str(path)})
            self.assertEqual(config.detector.brute_force_threshold, 7)


class TestCliConfigAndDbWiring(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_analyze_with_db_stores_and_findings_queries(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "analyser.db")
            code, out, _ = self.run_cli(
                ["analyze", str(SAMPLE_AUTH), "--year", "2026", "--db", db])
            self.assertEqual(code, 0)
            self.assertIn("Stored run #1", out)
            self.assertTrue(Path(db).is_file())
            code, out, _ = self.run_cli(
                ["findings", "--db", db, "--rule", "brute_force"])
            self.assertEqual(code, 0)
            self.assertIn("Brute-force", out)

    def test_config_file_thresholds_and_cli_flag_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            # Threshold so high the sample brute force cannot fire...
            config_path.write_text(
                "[detectors]\nbrute_force_threshold = 1000\n",
                encoding="utf-8")
            code, out, _ = self.run_cli(
                ["analyze", str(SAMPLE_AUTH), "--year", "2026",
                 "--config", str(config_path)])
            self.assertEqual(code, 0)
            self.assertNotIn("Brute-force login attempts", out)
            # ...but an explicit CLI flag beats the config file.
            code, out, _ = self.run_cli(
                ["analyze", str(SAMPLE_AUTH), "--year", "2026",
                 "--config", str(config_path), "--brute-threshold", "5"])
            self.assertEqual(code, 0)
            self.assertIn("Brute-force login attempts", out)

    def test_allow_ip_flag_suppresses(self):
        code, out, _ = self.run_cli(
            ["analyze", str(SAMPLE_AUTH), "--year", "2026",
             "--allow-ip", "203.0.113.0/24"])
        self.assertEqual(code, 0)
        self.assertNotIn("Brute-force login attempts from 203.0.113.45", out)

    def test_bad_config_returns_error_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            config_path.write_text("[allowlist]\nips = [\"bogus\"]\n",
                                   encoding="utf-8")
            code, _, err = self.run_cli(
                ["analyze", str(SAMPLE_AUTH), "--config", str(config_path)])
            self.assertEqual(code, 2)
            self.assertIn("allowlist", err)

    def test_findings_missing_db_returns_error_code(self):
        code, _, err = self.run_cli(
            ["findings", "--db", "/tmp/definitely-missing-analyser.db"])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)


if __name__ == "__main__":
    unittest.main()
