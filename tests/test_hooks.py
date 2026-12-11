"""Unit tests for ALPM hook parsing and matching."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cachyos_impact.hooks import scan_alpm_hooks


class TestHooks(unittest.TestCase):
    def test_package_and_negation_and_path_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hook_dir = Path(tmp)
            (hook_dir / "05-snap-pac.hook").write_text(
                """[Trigger]
Operation = Upgrade
Type = Package
Target = *
Target = !firefox

[Action]
Description = Creating pre snapshot
When = PreTransaction
Exec = /usr/bin/snap-pac
""",
                encoding="utf-8",
            )
            (hook_dir / "90-mkinitcpio.hook").write_text(
                """[Trigger]
Type = Path
Operation = Upgrade
Target = usr/lib/modules/*/vmlinuz

[Action]
Description = Updating linux initcpios
When = PostTransaction
Exec = /usr/share/libalpm/scripts/mkinitcpio install
""",
                encoding="utf-8",
            )

            matches = scan_alpm_hooks(["firefox", "linux-cachyos"], hook_dirs=[str(hook_dir)])
            by_name = {m.name: m for m in matches}

            self.assertIn("05-snap-pac.hook", by_name)
            self.assertEqual(by_name["05-snap-pac.hook"].matched_packages, ["linux-cachyos"])
            self.assertEqual(by_name["05-snap-pac.hook"].when, "PreTransaction")

            self.assertIn("90-mkinitcpio.hook", by_name)
            self.assertEqual(by_name["90-mkinitcpio.hook"].matched_packages, ["linux-cachyos"])


if __name__ == "__main__":
    unittest.main()
