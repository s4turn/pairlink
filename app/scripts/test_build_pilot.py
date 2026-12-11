import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from build_pilot import checkout_commit


class PilotCheckoutTest(unittest.TestCase):
    def test_build_uses_requested_commit_and_excludes_working_tree_artifacts(self):
        with TemporaryDirectory() as work:
            repo = Path(work) / "repo"
            subprocess.run(["git", "init", "--quiet", repo], check=True)

            def git(*args):
                return subprocess.check_output(["git", "-c", "user.name=Pairlink Test", "-c",
                                                "user.email=test@example.invalid", "-c",
                                                "commit.gpgsign=false", *args], cwd=repo, text=True).strip()

            (repo / "source").write_text("first")
            (repo / ".gitignore").write_text("prebuilt.apk\n")
            git("add", "source", ".gitignore")
            git("commit", "--quiet", "-m", "first")
            first = git("rev-parse", "HEAD")
            (repo / "source").write_text("second")
            git("commit", "--quiet", "-am", "second")
            (repo / "source").write_text("uncommitted")
            (repo / "prebuilt.apk").write_text("old cached output")
            result = Path(work) / "result"
            checkout_commit(repo, first, result)
            self.assertEqual("first", (result / "source").read_text())
            self.assertFalse((result / "prebuilt.apk").exists())
            self.assertEqual("uncommitted", (repo / "source").read_text())
            with self.assertRaisesRegex(ValueError, "full Git commit"):
                checkout_commit(repo, "HEAD", Path(work) / "other")


if __name__ == "__main__":
    unittest.main()
