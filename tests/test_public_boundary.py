"""Regression tests for the public-boundary URL and file scanner."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools import check_public_boundary as boundary

REPO_ROOT = Path(__file__).resolve().parents[1]


def git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


def make_temp_repo(root: Path) -> Path:
    repo = root / "repo"
    repo.mkdir()
    ignored = shutil.ignore_patterns("__pycache__", "*.pyc")
    shutil.copytree(REPO_ROOT / "harness", repo / "harness", ignore=ignored)
    shutil.copytree(REPO_ROOT / "tools", repo / "tools", ignore=ignored)
    (repo / "scripts").mkdir()
    shutil.copy2(
        REPO_ROOT / "scripts" / "check-public-boundary.sh",
        repo / "scripts" / "check-public-boundary.sh",
    )
    (repo / "README.md").write_text("# fixture\n", encoding="utf-8")
    git(repo, "init", "-q")
    return repo


class PublicBoundaryTests(unittest.TestCase):
    def test_scanner_finds_binary_symlink_and_unknown_nonpublic_repo(self) -> None:
        gh = "github." + "com"
        unknown = "https://" + gh + "/0waf/" + "some-private-repo"
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q")
            (repo / "binary.bin").write_bytes(
                b"\x00\x01" + unknown.encode("utf-8") + b"\x00"
            )
            (repo / "link-to-private").symlink_to(unknown + "/blob/main/x")
            (repo / "link-outside").symlink_to("/nonexistent/external-target")
            (repo / "public.txt").write_text(
                "see https://" + gh + "/0waf/waf-bench\n",
                encoding="utf-8",
            )
            git(repo, "add", ".")
            findings = boundary.scan_repository(repo)
            joined = "\n".join(findings)
            self.assertIn("binary.bin", joined)
            self.assertIn("link-to-private", joined)
            self.assertIn("link-outside", joined)
            self.assertNotIn("public.txt", joined)

    def test_shell_check_covers_binary_symlink_and_public_repo_allowlist(
        self,
    ) -> None:
        gh = "github." + "com"
        unknown = "https://" + gh + "/0waf/" + "some-private-repo"
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_temp_repo(Path(tmp))
            (repo / "binary.bin").write_bytes(
                b"\x00" + unknown.encode("utf-8") + b"\x00"
            )
            (repo / "link-to-private").symlink_to(unknown + "/raw")
            git(repo, "add", ".")
            result = subprocess.run(
                ["bash", "scripts/check-public-boundary.sh"],
                cwd=str(repo),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            combined = result.stdout + result.stderr
            self.assertIn("binary.bin", combined)
            self.assertIn("link-to-private", combined)

        with tempfile.TemporaryDirectory() as tmp:
            repo = make_temp_repo(Path(tmp))
            (repo / "README.md").write_text(
                "Public: https://" + gh + "/0waf/waf-bench\n",
                encoding="utf-8",
            )
            git(repo, "add", ".")
            result = subprocess.run(
                ["bash", "scripts/check-public-boundary.sh"],
                cwd=str(repo),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
