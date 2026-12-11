"""Regression tests for trusted release selection and complete source build caching."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import update_source as updater


class SourceUpdates(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.tag = "v0.2.2"
        self.commit = "a" * 40
        self.manifest = json.dumps({"schema": 1, "repository_id": updater.REPO_ID,
                                    "version": self.tag[1:], "commit": self.commit}).encode()
        endpoint = f"{updater.URL}/releases"
        self.metadata = {
            "tag_name": self.tag, "target_commitish": self.commit, "immutable": True,
            "draft": False, "prerelease": False, "html_url": f"{endpoint}/tag/{self.tag}",
            "assets": [{"name": "release-manifest.json", "state": "uploaded",
                        "browser_download_url": f"{endpoint}/download/{self.tag}/release-manifest.json",
                        "digest": "sha256:" + hashlib.sha256(self.manifest).hexdigest()}],
        }

    def test_immutable_manifest_tag_and_release_commit_must_agree(self):
        ref = f"refs/tags/{self.tag}"
        release = updater.Release(self.tag, self.commit, self.commit)
        with patch.object(updater, "read_url", side_effect=[json.dumps(self.metadata), self.manifest]), \
                patch.object(updater, "output", return_value=f"{self.commit}\t{ref}"):
            self.assertEqual(updater.latest_release(), release)
        with patch.object(updater, "read_url", side_effect=[json.dumps(self.metadata), self.manifest]), \
                patch.object(updater, "output", return_value=f"{'b' * 40}\t{ref}"):
            with self.assertRaisesRegex(ValueError, "Git tag"):
                updater.latest_release()
        with patch.object(updater, "read_url", return_value=self.manifest):
            with self.assertRaisesRegex(ValueError, "immutable"):
                updater.validate_release(dict(self.metadata, immutable=False))
            with self.assertRaisesRegex(ValueError, "disagrees"):
                updater.validate_release(dict(self.metadata, target_commitish="b" * 40))
        with patch.object(updater, "read_url", return_value=self.manifest + b" "):
            with self.assertRaisesRegex(ValueError, "differs"):
                updater.validate_release(self.metadata)

    def test_only_original_commit_allowed_for_legacy_pilot(self):
        tag = updater.LEGACY_TAG
        record = dict(self.metadata, tag_name=tag, target_commitish=updater.LEGACY_COMMIT,
                      html_url=f"{updater.URL}/releases/tag/{tag}", id=478597493, immutable=False)
        self.assertEqual(updater.validate_release(record), (tag, updater.LEGACY_COMMIT))
        with self.assertRaisesRegex(ValueError, "original pilot"):
            updater.validate_release(dict(record, target_commitish=self.commit))

    def test_checkout_resolves_annotated_tag_to_recorded_commit(self):
        repo = self.root / "fixture"
        repo.mkdir()
        def git(*args):
            return subprocess.check_output(["git", "-c", "user.name=Fixture", "-c",
                                            "user.email=fixture@example.invalid", *args],
                                           cwd=repo, text=True).strip()
        git("init", "-q")
        git("commit", "-q", "--allow-empty", "-m", "fixture")
        git("tag", "-a", self.tag, "-m", "fixture")
        tag = git("rev-parse", self.tag)
        commit = git("rev-parse", "HEAD")
        with patch.object(updater, "URL", repo.as_uri()):
            updater.checkout(self.root / "valid", updater.Release(self.tag, commit, tag))
            with self.assertRaisesRegex(ValueError, "checkout"):
                updater.checkout(self.root / "invalid", updater.Release(self.tag, "1" * 40, tag))

    def test_repairs_preserve_legacy_and_damaged_bundles(self):
        mode, system, arch = "desktop", "linux", "x64"
        release = updater.Release(self.tag, self.commit, self.commit)
        old = self.root / self.tag / "linux-x64-desktop"
        old.mkdir(parents=True)
        (old / "pairlink").write_text("old executable")
        (old / updater.MARKER).write_text(json.dumps({"tag_object": self.commit, "commit": self.commit}))
        def checkout(source, _release):
            (source / "scripts").mkdir(parents=True)
            # A trusted release supplies its own build recipe. Produce a small, complete fixture.
            (source / "scripts/build_source.py").write_text(
                "import pathlib,sys\np=pathlib.Path(sys.argv[2]); p.mkdir()\n"
                "(p/'pairlink').write_text('fixture'); (p/'pairlink').chmod(0o755)\n"
                "(p/'lib').mkdir(); (p/'lib/core').write_text('core')\n")
        with patch.object(updater, "latest_release", return_value=release), \
                patch.object(updater, "checkout", side_effect=checkout) as cloned:
            first = updater.update(mode, self.root, system, arch)
            self.assertNotEqual(first, old)
            self.assertEqual(updater.update(mode, self.root, system, arch), first)
            self.assertEqual(cloned.call_count, 1)
            (first / "lib/core").unlink()
            second = updater.update(mode, self.root, system, arch)
            self.assertNotEqual(second, first)
            self.assertEqual((second / "lib/core").read_text(), "core")
            self.assertFalse((first / "lib/core").exists())
            self.assertEqual((old / "pairlink").read_text(), "old executable")
            (second / "lib/core").write_text("xxxx")
            third = updater.update(mode, self.root, system, arch)
            self.assertNotEqual(third, second)
            self.assertEqual(cloned.call_count, 3)

    @unittest.skipIf(os.name == "nt", "symlink and POSIX permission handling")
    def test_inventory_covers_directories_modes_and_link_targets(self):
        (self.root / "a").write_text("same")
        (self.root / "b").write_text("same")
        link = self.root / "library"
        link.symlink_to("a")
        original = updater.tree_digest(self.root)
        link.unlink()
        link.symlink_to("b")
        changed = updater.tree_digest(self.root)
        self.assertNotEqual(changed, original)
        (self.root / "a").chmod(0o755)
        self.assertNotEqual(updater.tree_digest(self.root), changed)
        before = updater.tree_digest(self.root)
        (self.root / "empty").mkdir()
        self.assertNotEqual(updater.tree_digest(self.root), before)


if __name__ == "__main__":
    unittest.main()
