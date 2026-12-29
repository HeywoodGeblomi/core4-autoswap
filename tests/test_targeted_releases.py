import copy
import itertools
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import check_clearance as cc
from test_check_clearance import HEAD, OLD, roster_fixture, snapshot


def release(tag, hour, **changes):
    r = {
        "id": 1, "tag_name": tag, "draft": False, "prerelease": False,
        "published_at": f"2026-12-28T{hour:02d}:00:00Z" if hour is not None else None,
    }
    r.update(changes)
    return r


class CollectorAPI:
    """Minimal GitHub API for collecting release and tag evidence."""

    def __init__(self, slot, releases, extra_tags=()):
        self.slot = slot
        self.releases = releases
        self.tags = [r["tag_name"] for r in releases if r["tag_name"] not in extra_tags]
        self.tags = list(dict.fromkeys(self.tags + list(extra_tags)))

    def get(self, path, missing_ok=False):
        base = "/repos/" + self.slot["repo"]
        sub = path[len(base):]
        if sub == "":
            return {"full_name": self.slot["repo"], "archived": False,
                    "visibility": "public", "default_branch": "main"}
        if sub == "/git/ref/heads/main":
            return {"object": {"sha": HEAD}}
        if sub == "/git/tags/" + "c" * 40:
            return {"tag": self.slot["target_tag"], "object": {"type": "commit", "sha": HEAD}}
        if sub.startswith("/compare/"):
            return {"status": "ahead"}
        if sub.startswith("/git/trees/"):
            return {"truncated": False, "tree": []}
        if sub == "/rules/branches/main":
            return []
        raise AssertionError(f"unexpected GET {path}")

    def pages(self, path, key=None, stop=None):
        if "/check-runs" in path or "/statuses" in path or "/pulls?" in path:
            return []
        if path.endswith("/git/matching-refs/tags/"):
            return [
                {"ref": "refs/tags/" + name,
                 "object": {"type": "tag", "sha": "c" * 40}
                 if name == self.slot["target_tag"] else {"type": "commit", "sha": OLD}}
                for name in self.tags
            ]
        if path.endswith("/releases"):
            return copy.deepcopy(self.releases)
        if path.endswith("/rulesets?includes_parents=true"):
            return []
        if "/assets" in path:
            return []
        raise AssertionError(f"unexpected pages {path}")


class TargetedReleaseTests(unittest.TestCase):
    def setUp(self):
        self.slot = roster_fixture()["slots"][0]
        self.slot["target_tag"] = "v1.0.2"
        self.s = snapshot(self.slot)

    def collect(self, releases, extra_tags=()):
        collected = cc.collect_slot(CollectorAPI(self.slot, releases, extra_tags), self.slot)
        self.assertEqual(collected["errors"], [])
        s = copy.deepcopy(self.s)
        for key in ("tag", "release", "other_versions"):
            s[key] = collected[key]
        return s

    def standard(self):
        return [release("v1.0.1", 10), release("v1.0.2", 11)]

    def assertClear(self, s):
        d = cc.evaluate_slot(s)
        self.assertEqual(d.decision, cc.CLEAR, d.details)
        self.assertEqual(d.reasons, ["ALL_GATES_PASSED"])

    def assertBlocked(self, s, *codes):
        d = cc.evaluate_slot(s)
        self.assertEqual(d.decision, cc.HUMAN_REVIEW, d.details)
        for code in codes:
            self.assertIn(code, d.reasons, d.details)
        return d

    def test_earlier_patch_releases_then_target_clear(self):
        releases = [release("v1.0.0", 8), release("v1.0.1", 10), release("v1.0.2", 11)]
        for order in itertools.permutations(releases):
            with self.subTest(order=[r["tag_name"] for r in order]):
                self.assertClear(self.collect(list(order)))

    def test_two_component_earlier_release_clears(self):
        self.slot["target_tag"] = "v0.2.1"
        self.s = snapshot(self.slot)
        self.assertClear(self.collect([release("v0.2", 10), release("v0.2.1", 11)]))

    def test_numeric_version_order(self):
        self.slot["target_tag"] = "v1.0.10"
        self.s = snapshot(self.slot)
        self.assertClear(self.collect([release("v1.0.9", 10), release("v1.0.2", 9),
                                       release("v1.0.10", 11)]))

    def test_newer_release_exceeding_target_is_ambiguous(self):
        for target_present in (True, False):
            with self.subTest(target_present=target_present):
                releases = [release("v1.0.1", 9), release("v1.0.3", 12)]
                if target_present:
                    releases.append(release("v1.0.2", 11))
                self.assertBlocked(self.collect(releases), "AMBIGUOUS_VERSION", "VERSION_NOT_INCREASING")

    def test_higher_release_without_earlier_cycle_release(self):
        # Keep the existing regression code for a single higher cycle release.
        self.assertBlocked(self.collect([release("v1.0.2", 11), release("v2.0.0", 12)]),
                           "VERSION_NOT_INCREASING")

    def test_target_not_published_does_not_select_another_release(self):
        d = cc.evaluate_slot(self.collect([release("v1.0.0", 9), release("v1.0.1", 10)]))
        self.assertNotEqual(d.decision, cc.CLEAR)
        self.assertIn("AMBIGUOUS_VERSION", [x.split(":")[0] for x in d.details])

    def test_lower_version_published_after_target_is_ambiguous(self):
        self.assertBlocked(self.collect([release("v1.0.1", 12), release("v1.0.2", 11)]),
                           "AMBIGUOUS_VERSION")

    def test_publication_time_tie_is_ambiguous(self):
        for tied in ("2026-12-28T11:00:00Z", "2026-12-28T06:00:00-05:00"):
            with self.subTest(tied=tied):
                self.assertBlocked(
                    self.collect([release("v1.0.1", 11, published_at=tied), release("v1.0.2", 11)]),
                    "AMBIGUOUS_VERSION",
                )

    def test_inconsistent_or_tied_intermediate_releases_are_ambiguous(self):
        for first, second in ((10, 9), (9, 9)):
            with self.subTest(first=first, second=second):
                self.assertBlocked(
                    self.collect([release("v1.0.0", first), release("v1.0.1", second),
                                  release("v1.0.2", 11)]),
                    "AMBIGUOUS_VERSION",
                )

    def test_equivalent_version_alias_remains_blocked(self):
        self.slot["target_tag"] = "v1.0.0"
        self.s = snapshot(self.slot)
        self.assertBlocked(self.collect([release("v0.9", 9), release("v1.0", 10),
                                         release("v1.0.0", 11)]),
                           "AMBIGUOUS_VERSION", "VERSION_NOT_INCREASING")
        self.slot["target_tag"] = "v1.0.2"
        self.s = snapshot(self.slot)
        self.assertBlocked(self.collect([release("v1.0", 9), release("v1.0.0", 10),
                                         release("v1.0.2", 11)]),
                           "AMBIGUOUS_VERSION")

    def test_unorderable_or_nonfinal_cycle_release_is_ambiguous(self):
        bad = [
            release("nightly", 10),
            release("v1.0.1-rc.1", 10),
            release("v1.0.1", 10, prerelease=True),
            release("v1.0.1", 10, draft=True),
            release("v1.0.1", 10, draft=None),
        ]
        for r in bad:
            with self.subTest(release=r):
                self.assertBlocked(self.collect([r, release("v1.0.2", 11)]), "AMBIGUOUS_VERSION")

    def test_duplicate_earlier_release_is_ambiguous(self):
        self.assertBlocked(
            self.collect([release("v1.0.1", 9), release("v1.0.1", 10), release("v1.0.2", 11)]),
            "AMBIGUOUS_VERSION",
        )

    def test_duplicate_target_release_fails_collection(self):
        collected = cc.collect_slot(
            CollectorAPI(self.slot, [release("v1.0.2", 10), release("v1.0.2", 11)]), self.slot)
        self.assertTrue(collected["errors"])
        d = cc.evaluate_slot(collected)
        self.assertNotEqual(d.decision, cc.CLEAR)

    def test_target_must_match_exact_final_release_in_cycle(self):
        cases = [
            ("release", {"tag_name": "v1.0.1"}, "RELEASE_MISMATCH"),
            ("release", {"draft": True}, "RELEASE_NOT_FINAL"),
            ("release", {"prerelease": True}, "RELEASE_NOT_FINAL"),
            ("release", {"published_at": None}, "RELEASE_NOT_FINAL"),
            ("release", {"published_at": "2026-12-27T00:00:00Z"}, "RELEASE_BEFORE_ENTRY"),
            ("tag", {"name": "v1.0.3"}, "TAG_MISMATCH"),
        ]
        for key, change, code in cases:
            with self.subTest(key=key, change=change):
                s = self.collect(self.standard())
                s[key].update(change)
                self.assertBlocked(s, code, "AMBIGUOUS_VERSION")
        for key, code in (("release", "RELEASE_MISSING"), ("tag", "TAG_MISSING")):
            with self.subTest(missing=key):
                s = self.collect(self.standard())
                s[key] = None
                d = cc.evaluate_slot(s)
                self.assertNotEqual(d.decision, cc.CLEAR)
                self.assertIn(code, d.reasons)
                self.assertIn("AMBIGUOUS_VERSION", d.reasons)

    def test_missing_or_invalid_release_metadata_fails_closed(self):
        for metadata in (None, [], [{"tag_name": "v1.0.1"}],
                         [release("v1.0.1", 10, published_at="yesterday")],
                         [release("v1.0.0", 10)], "invalid"):
            with self.subTest(metadata=metadata):
                s = self.collect(self.standard())
                s["other_versions"][0]["releases"] = metadata
                self.assertBlocked(s, "AMBIGUOUS_VERSION")
        s = self.collect(self.standard())
        del s["other_versions"][0]["releases"]
        self.assertBlocked(s, "AMBIGUOUS_VERSION")

    def test_duplicate_snapshot_entries_are_ambiguous(self):
        s = self.collect(self.standard())
        s["other_versions"].append(copy.deepcopy(s["other_versions"][0]))
        self.assertBlocked(s, "AMBIGUOUS_VERSION")

    def test_previous_cycle_and_unpublished_drafts_do_not_block(self):
        releases = [
            release("v0.9.0", 1),
            release("v1.0.0", None, draft=True),
            release("v1.0.1", 5),  # Exactly entered_at belongs to this cycle.
            release("v1.0.2", 11),
        ]
        self.assertClear(self.collect(releases, extra_tags=("v0.8.0",)))

    def test_higher_release_from_previous_cycle_still_blocks(self):
        self.assertBlocked(
            self.collect(self.standard() + [release("v2.0.0", 1)]),
            "AMBIGUOUS_VERSION", "VERSION_NOT_INCREASING",
        )

    def test_other_clearance_gates_still_apply(self):
        s = self.collect(self.standard())
        s["tag"]["annotated"] = False
        self.assertBlocked(s, "TAG_NOT_ANNOTATED")
        s = self.collect(self.standard())
        s["tag"].update(commit=OLD, relation="ahead")
        self.assertBlocked(s, "UNRELEASED_COMMITS")
        s = self.collect(self.standard())
        s["checks"][0]["conclusion"] = "failure"
        self.assertBlocked(s, "CI_NOT_GREEN")
