"""CLI integration tests for cachyos_impact."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from cachyos_impact.cli import main


class TestCLI(unittest.TestCase):
    def test_analyze_sample_high_risk_fail_on_and_html_output(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        sample_path = repo_root / "examples" / "sample_high_risk_kernel_desync.txt"

        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "report.html"
            hist_dir = Path(tmp) / "history"
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = main(
                    [
                        "--input",
                        str(sample_path),
                        "--no-local-db",
                        "--format",
                        "html",
                        "--output",
                        str(html_out),
                        "--fail-on",
                        "high",
                        "--save-history",
                        "--history-dir",
                        str(hist_dir),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertTrue(html_out.is_file())
            self.assertIn("KERNEL_MODULE_DESYNC", html_out.read_text(encoding="utf-8"))

            hist_buf = io.StringIO()
            with contextlib.redirect_stdout(hist_buf):
                hist_rc = main(["history", "--history-dir", str(hist_dir), "--format", "json"])
            self.assertEqual(hist_rc, 0)
            history_rows = json.loads(hist_buf.getvalue())
            self.assertEqual(len(history_rows), 1)
            self.assertIn(history_rows[0]["overall_risk_level"], ("HIGH", "CRITICAL"))

    def test_analyze_json_format_and_zero_exit_below_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            upd = Path(tmp) / "updates.txt"
            upd.write_text("bat 0.26.1-1 -> 0.26.2-1\n", encoding="utf-8")
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = main(
                    [
                        "analyze",
                        "--input",
                        str(upd),
                        "--no-local-db",
                        "--format",
                        "json",
                        "--fail-on",
                        "high",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(stdout_buf.getvalue())
            self.assertEqual(payload["overall_risk_level"], "LOW")

    def test_missing_input_returns_error_code_1(self) -> None:
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            rc = main(["--input", "/nonexistent/path/to/updates.txt", "--no-local-db"])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
