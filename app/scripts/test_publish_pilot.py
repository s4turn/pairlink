import hashlib
from contextlib import nullcontext
from pathlib import Path
import unittest
from unittest.mock import patch

import publish_pilot as pilot


class PilotPublicationTests(unittest.TestCase):
    def setUp(self):
        self.commit = "b" * 40
        self.version = "0.2.2"
        self.build = 4
        self.name = pilot.apk_name(self.version)
        self.apk = b"test build"
        self.records, self.hashes = pilot.release_records(
            self.version, self.build, self.commit, hashlib.sha256(self.apk).hexdigest(), len(self.apk)
        )
        self.remote = {"tag_name": "v" + self.version, "name": "Pairlink 0.2.2 (build 4)",
                       "target_commitish": self.commit, "prerelease": False, "draft": False,
                       "immutable": True, "html_url": "https://github.com/s4turn/pairlink/releases/tag/v0.2.2",
                       "assets": [{"name": name, "state": "uploaded", "digest": "sha256:" + digest,
                                   "size": len(self.apk if name == self.name else self.records[name])}
                                  for name, digest in self.hashes.items()]}

    def verify(self):
        return pilot.verify_published(self.remote, self.version, self.build, self.commit)

    def test_repeat_verifies_published_content_without_a_new_build(self):
        with patch.object(pilot, "verify_tag") as check:
            self.assertEqual(self.verify(), self.remote["html_url"])
            check.assert_called_once_with("v0.2.2", self.commit)
            for asset in self.remote["assets"]:
                with self.subTest(name=asset["name"]):
                    digest, asset["digest"] = asset["digest"], "sha256:" + "c" * 64
                    with self.assertRaises(ValueError):
                        self.verify()
                    asset["digest"] = digest

    def test_rejects_mutable_release_or_different_commit(self):
        self.remote["immutable"] = False
        with self.assertRaisesRegex(ValueError, "immutable"):
            self.verify()
        self.remote.update(immutable=True, target_commitish="main")
        with self.assertRaisesRegex(ValueError, "identity"):
            self.verify()

    def test_destination_pins_public_repository_id_and_immutability(self):
        target = {"id": pilot.REPO_ID, "full_name": pilot.REPO, "visibility": "public"}
        with patch.object(pilot, "api", side_effect=[target, {"enabled": True}]):
            pilot.check_destination()
        for changed in ({"id": 1}, {"full_name": "someone/pairlink"}, {"visibility": "private"}):
            with self.subTest(changed=changed), patch.object(pilot, "api", return_value={**target, **changed}):
                with self.assertRaises(ValueError):
                    pilot.check_destination()
        with patch.object(pilot, "api", side_effect=[target, {"enabled": False}]):
            with self.assertRaisesRegex(ValueError, "immutable releases"):
                pilot.check_destination()

    def test_promotion_requires_increasing_version_and_build(self):
        with patch.object(pilot, "api", return_value={"name": "Pairlink 0.2.2 (build 4)"}):
            pilot.check_newer("0.2.3", 5)
            for version, build in (("0.2.1", 3), ("0.2.3", 4), ("0.2.2", 5)):
                with self.assertRaises(ValueError):
                    pilot.check_newer(version, build)

    def test_stale_candidate_is_rejected_inside_publication_lock(self):
        with patch.object(pilot, "check_destination"), patch.object(
            pilot, "publication_lock", return_value=nullcontext()
        ) as lock, patch.object(pilot, "release_for_tag", return_value=None), patch.object(
            pilot, "api", return_value={"name": "Pairlink 0.2.3 (build 5)"}
        ) as api:
            with self.assertRaisesRegex(ValueError, "newer version"):
                pilot.publish(Path("/candidate"), self.hashes, self.version, self.build, self.commit)
            lock.assert_called_once_with(self.commit)
            api.assert_called_once_with("/releases/latest", optional=True)

    def test_interrupted_draft_cannot_mix_old_and_new_build(self):
        remote = self.remote
        remote.update(draft=True, id=12)
        remote["assets"] = [dict(remote["assets"][0], id=100, digest="sha256:" + "f" * 64),
                            dict(remote["assets"][1], id=101)]
        with patch.object(pilot, "api") as api, patch.object(pilot, "run") as run:
            pilot.stage_assets(remote, Path("/candidate"), self.hashes)
            api.assert_called_once_with("/releases/assets/100", method="DELETE")
            uploaded = {args.args[4].name for args in run.call_args_list}
            self.assertEqual(uploaded, {self.name, pilot.SUMS})
        remote["draft"] = False
        with self.assertRaises(ValueError):
            pilot.stage_assets(remote, Path("/candidate"), self.hashes)

    def test_promotions_are_mutually_exclusive_and_release_on_failure(self):
        # Both contenders use the same real context manager. Model GitHub's
        # atomic ref creation and Git's compare-and-delete lease.
        branch = {}
        holder_number = 0

        def git_api(endpoint, method="GET", data=None, optional=False):
            nonlocal holder_number
            if endpoint == "/git/commits/" + self.commit:
                return {"tree": {"sha": "0" * 40}}
            if endpoint == "/git/commits" and method == "POST":
                holder_number += 1
                return {"sha": f"{holder_number:040x}"}
            if endpoint == "/git/refs" and method == "POST":
                if branch:
                    raise RuntimeError("Reference already exists")
                branch["sha"] = data["sha"]
                return {}
            if endpoint == "/git/ref/" + pilot.LOCK:
                return {"object": branch} if branch else None
            self.fail(endpoint)

        def git_push(*args):
            self.assertIn(f"--force-with-lease=refs/{pilot.LOCK}:{branch['sha']}", args)
            branch.clear()

        with patch.object(pilot, "api", side_effect=git_api), patch.object(pilot, "run", side_effect=git_push):
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                with pilot.publication_lock(self.commit):
                    with self.assertRaisesRegex(ValueError, "Another publisher"):
                        with pilot.publication_lock(self.commit):
                            self.fail("Second publisher entered the critical section")
                    self.assertTrue(branch)
                    raise RuntimeError("interrupted")
            self.assertFalse(branch)
            with pilot.publication_lock(self.commit):
                self.assertTrue(branch)
            self.assertFalse(branch)


if __name__ == "__main__":
    unittest.main()
