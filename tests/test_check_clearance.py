import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_clearance as cc
import publish_plan as pp

HEAD = "a" * 40
OLD = "b" * 40
PIN = "3d3c42e5aac5ba805825da76410c181273ba90b1"


def record(data: bytes):
    return cc._file_record(data)


def project(name="example"):
    return {
        "repo": "HeywoodGeblomi/" + name,
        "target_tag": "v1.0.0",
        "visibility": "public",
        "required_checks": ["test"],
        "required_rulesets": [29662826],
        "spec_files": ["spec/export.json"],
        "required_checksums": ["SHA256SUMS"],
        "require_checksums": True,
        "require_attestation": False,
        "attestation_assets": [],
        "pending_actions": [],
        "notes": "",
    }


def roster_fixture(queued=2):
    slots = []
    for i in range(1, 5):
        s = project(f"slot-{i}")
        s.update(id=i, status="in_progress", cycle=1, entered_at="2026-12-28T05:00:00Z")
        slots.append(s)
    return {
        "schema_version": 1,
        "owner": "HeywoodGeblomi",
        "visibility": "public",
        "create_kickoff_issues": True,
        "slots": slots,
        "queue": [project(f"next-{i}") for i in range(1, queued + 1)],
        "history": [],
    }


def snapshot(slot):
    spec = b'{"ok": true}\n'
    sums = (hashlib.sha256(spec).hexdigest() + "  spec/export.json\n").encode()
    asset = b"release artifact\n"
    asset_sums = (hashlib.sha256(asset).hexdigest() + "  artifact.bin\n").encode()
    return {
        "slot": copy.deepcopy(slot),
        "errors": [],
        "repository": {
            "full_name": slot["repo"], "archived": False,
            "visibility": "public", "default_branch": "main",
        },
        "head": HEAD,
        "head_stable": True,
        "checks": [{"name": "test", "status": "completed", "conclusion": "success", "head_sha": HEAD}],
        "ruleset_required_checks": [],
        "pull_requests": [{
            "number": 1, "merged_at": "2026-12-28T10:00:00Z",
            "base": "main", "on_main": True, "labels": [],
        }],
        "tag": {"name": slot["target_tag"], "annotated": True, "commit": HEAD, "relation": "identical"},
        "release": {
            "tag_name": slot["target_tag"], "draft": False, "prerelease": False,
            "published_at": "2026-12-28T11:00:00Z",
        },
        "other_versions": [{"name": "v0.9.0", "new_since_entry": False}],
        "rulesets": [{"id": 29662826, "name": "protect-main", "enforcement": "active"}],
        "workflows": {
            ".github/workflows/ci.yml":
                f"name: CI\non: push\npermissions:\n  contents: read\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@{PIN} # v7\n"
        },
        "files": {"spec/export.json": record(spec), "SHA256SUMS": record(sums)},
        "discovered_specs": ["spec/export.json"],
        "assets": {"artifact.bin": record(asset), "SHA256SUMS": record(asset_sums)},
        "manifests": [
            {"kind": "repo", "path": "SHA256SUMS",
             "entries": [{"path": "spec/export.json", "sha256": record(spec)["sha256"]}], "error": None},
            {"kind": "release", "path": "SHA256SUMS",
             "entries": [{"path": "artifact.bin", "sha256": record(asset)["sha256"]}], "error": None},
        ],
        "attestations": {},
        "candidates": {},
    }


def candidate_info(q):
    return {
        "full_name": q["repo"], "archived": False,
        "visibility": q["visibility"], "default_branch": "main",
    }


class Base(unittest.TestCase):
    def setUp(self):
        self.r = roster_fixture()
        self.s = snapshot(self.r["slots"][0])
        self.s["candidates"] = {q["repo"]: candidate_info(q) for q in self.r["queue"]}

    def assertReview(self, code, s=None):
        d = cc.evaluate_slot(self.s if s is None else s)
        self.assertEqual(d.decision, cc.HUMAN_REVIEW, d.details)
        self.assertIn(code, d.reasons, d.details)
        return d

    def decide(self):
        return cc.evaluate_slot(self.s)


class ConfigTests(Base):
    def assertRosterInvariants(self, r):
        self.assertEqual(cc.validate_roster(r), r)
        self.assertEqual(r["schema_version"], 1)
        self.assertIn(r["visibility"], ("public", "private"))

        def nonempty(value):
            self.assertIsInstance(value, str)
            self.assertTrue(value.strip())

        def valid_repo(value):
            self.assertIsInstance(value, str)
            self.assertIsNotNone(cc.REPO_RE.fullmatch(value), value)
            self.assertNotIn(value.split("/")[1], (".", ".."))

        slots = r["slots"]
        self.assertIsInstance(slots, list)
        self.assertEqual(len(slots), 4)
        for s in slots:
            self.assertIs(type(s["id"]), int)
        self.assertEqual(sorted(s["id"] for s in slots), [1, 2, 3, 4])

        seen = set()

        def unique_repo(value):
            valid_repo(value)
            key = value.lower()
            self.assertNotIn(key, seen, f"duplicate repository: {value}")
            seen.add(key)

        for s in slots:
            with self.subTest(slot=s["id"]):
                unique_repo(s["repo"])
                nonempty(s["target_tag"])
                self.assertIn(s["status"], ("in_progress", "cleared"))
                self.assertIs(type(s["cycle"]), int)
                self.assertGreaterEqual(s["cycle"], 1)
                self.assertIsInstance(s["entered_at"], str)
                self.assertIsNotNone(re.fullmatch(
                    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})",
                    s["entered_at"],
                ), s["entered_at"])
                entered = datetime.fromisoformat(s["entered_at"].replace("Z", "+00:00"))
                self.assertIsNotNone(entered.utcoffset())
                self.assertIsInstance(s["required_checks"], list)
                self.assertTrue(s["required_checks"])
                for check in s["required_checks"]:
                    nonempty(check)
                self.assertIn(s["visibility"], ("public", "private"))

        queue = r.get("queue", [])
        self.assertIsInstance(queue, list)
        for n, q in enumerate(queue):
            with self.subTest(queue=n):
                unique_repo(q["repo"])
                nonempty(q["target_tag"])

        history = r.get("history", [])
        self.assertIsInstance(history, list)
        for n, h in enumerate(history):
            with self.subTest(history=n):
                self.assertIs(type(h["slot"]), int)
                self.assertIn(h["slot"], (1, 2, 3, 4))
                valid_repo(h["repo"])
                nonempty(h["tag"])
                nonempty(h["commit"])

    def test_repository_roster_is_valid_and_matches_board(self):
        r = cc.load_roster(ROOT / "roster.toml")
        self.assertRosterInvariants(r)
        self.assertEqual((ROOT / "BOARD.md").read_text(encoding="utf-8"), cc.render_board(r))

    def test_roster_invariants_hold_across_rotations(self):
        before = roster_fixture(queued=2)
        self.assertRosterInvariants(before)
        next_roster, _, _ = cc.apply_autoswap(before, [self.decide()])
        self.assertNotEqual(next_roster["slots"], before["slots"])
        self.assertTrue(next_roster["history"])
        self.assertRosterInvariants(next_roster)
        self.assertRosterInvariants(roster_fixture(queued=0))

    def test_round_trip_both_parsers(self):
        self.r["slots"][0]["notes"] = 'Quotes "quoted", slash \\, newline\n and unicode — ok'
        text = cc.dump_roster(self.r)
        self.assertEqual(cc.parse_roster(text), self.r)
        self.assertEqual(cc.parse_roster(text, force_fallback=True), self.r)
        original = (ROOT / "roster.toml").read_text()
        self.assertEqual(cc.parse_roster(original), cc.parse_roster(original, force_fallback=True))

    def test_unknown_keys_rejected_everywhere(self):
        for location in ("root", "slot", "queue", "history"):
            with self.subTest(location=location):
                r = copy.deepcopy(self.r)
                r["history"] = [{
                    "slot": 1, "repo": "HeywoodGeblomi/old", "tag": "v0.1",
                    "commit": OLD, "cleared_on": "2026-12-26",
                }]
                target = {
                    "root": r, "slot": r["slots"][0],
                    "queue": r["queue"][0], "history": r["history"][0],
                }[location]
                target["typo"] = True
                with self.assertRaises(cc.ConfigError):
                    cc.validate_roster(r)

    def test_duplicate_repositories_rejected_case_insensitively(self):
        for target in ("slot", "queue"):
            r = copy.deepcopy(self.r)
            if target == "slot":
                r["slots"][1]["repo"] = r["slots"][0]["repo"].upper()
            else:
                r["queue"][0]["repo"] = r["slots"][0]["repo"].lower()
            with self.subTest(target=target), self.assertRaises(cc.ConfigError):
                cc.validate_roster(r)

    def test_invalid_fields_rejected(self):
        cases = [
            ("status", "done"), ("target_tag", "1.0"), ("target_tag", "v01.2"),
            ("target_tag", "latest"), ("target_tag", "v1.0-rc1"),
            ("cycle", True), ("id", 5), ("entered_at", "2026-12-28"),
            ("require_attestation", "false"), ("required_checks", []),
            ("spec_files", ["../secret"]), ("spec_files", ["/etc/passwd"]),
            ("pending_actions", ["anything"]), ("visibility", "internal"),
            ("repo", "someone/else"), ("released_commit", "abc1234"),
            ("status", "cleared"),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                r = copy.deepcopy(self.r)
                r["slots"][0][key] = value
                with self.assertRaises(cc.ConfigError):
                    cc.validate_roster(r)

    def test_missing_field_and_wrong_slot_count(self):
        r = copy.deepcopy(self.r)
        del r["slots"][0]["repo"]
        with self.assertRaises(cc.ConfigError):
            cc.validate_roster(r)
        self.r["slots"].pop()
        with self.assertRaises(cc.ConfigError):
            cc.validate_roster(self.r)

    def test_duplicate_toml_keys_rejected(self):
        text = cc.dump_roster(self.r)
        text = "schema_version = 1\n" + text
        for fallback in (False, True):
            with self.subTest(fallback=fallback), self.assertRaises(cc.ConfigError):
                cc.parse_roster(text, force_fallback=fallback)

    def test_two_component_legacy_tags_supported(self):
        self.assertEqual(cc.version("v0.2"), (0, 2, 0))
        self.assertEqual(cc.version("v1.0"), (1, 0, 0))


class ClearanceTests(Base):
    def test_clean_clearance(self):
        d = self.decide()
        self.assertEqual((d.decision, d.reasons), (cc.CLEAR, ["ALL_GATES_PASSED"]))
        self.assertEqual(d, self.decide())

    def test_unfinished_work_holds(self):
        self.s["tag"] = None
        self.s["release"] = None
        self.s["pull_requests"] = []
        d = self.decide()
        self.assertEqual(d.decision, cc.HOLD_IN_PROGRESS)
        self.assertIn("TAG_NOT_CREATED", d.reasons)

    def test_ci_failures_are_closed(self):
        for status, conclusion in [
            ("completed", "failure"), ("completed", "skipped"),
            ("completed", "cancelled"), ("completed", "neutral"),
            ("completed", "timed_out"), ("in_progress", None), ("queued", None),
        ]:
            with self.subTest(status=status, conclusion=conclusion):
                s = copy.deepcopy(self.s)
                s["checks"][0].update(status=status, conclusion=conclusion)
                self.assertReview("CI_NOT_GREEN", s)

    def test_missing_and_wrong_commit_checks(self):
        self.s["checks"] = []
        self.assertReview("CI_MISSING")
        self.setUp()
        self.s["checks"][0]["head_sha"] = OLD
        self.assertReview("CI_WRONG_COMMIT")

    def test_ruleset_required_check_is_enforced(self):
        self.s["ruleset_required_checks"] = ["integrity-gate"]
        self.assertReview("CI_MISSING")

    def test_pr_must_be_merged_to_main_during_cycle(self):
        mutations = [
            {"merged_at": None},
            {"merged_at": "2026-12-27T10:00:00Z"},
            {"base": "develop"},
            {"on_main": False},
        ]
        for m in mutations:
            with self.subTest(m=m):
                s = copy.deepcopy(self.s)
                s["pull_requests"][0].update(m)
                d = cc.evaluate_slot(s)
                self.assertEqual(d.decision, cc.HOLD_IN_PROGRESS)
                self.assertIn("PR_NOT_MERGED", d.reasons)

    def test_optional_core4_pr_label(self):
        self.s["slot"]["core4_pr_label"] = "core4"
        self.assertEqual(self.decide().decision, cc.HOLD_IN_PROGRESS)
        self.s["pull_requests"][0]["labels"] = ["core4"]
        self.assertEqual(self.decide().decision, cc.CLEAR)

    def test_lightweight_tag(self):
        self.s["tag"]["annotated"] = False
        self.assertReview("TAG_NOT_ANNOTATED")

    def test_unreleased_commits_past_tag(self):
        self.s["tag"].update(commit=OLD, relation="ahead")
        self.assertReview("UNRELEASED_COMMITS")

    def test_diverged_tag(self):
        self.s["tag"].update(commit=OLD, relation="diverged")
        self.assertReview("TAG_HEAD_MISMATCH")

    def test_tag_without_release(self):
        self.s["release"] = None
        self.assertReview("RELEASE_MISSING")

    def test_release_without_tag(self):
        self.s["tag"] = None
        self.assertReview("TAG_MISSING")

    def test_draft_prerelease_and_old_release(self):
        for change, code in [
            ({"draft": True}, "RELEASE_NOT_FINAL"),
            ({"prerelease": True}, "RELEASE_NOT_FINAL"),
            ({"published_at": "2026-12-01T00:00:00Z"}, "RELEASE_BEFORE_ENTRY"),
            ({"tag_name": "v2.0"}, "RELEASE_MISMATCH"),
        ]:
            with self.subTest(change=change):
                s = copy.deepcopy(self.s)
                s["release"].update(change)
                self.assertReview(code, s)

    def test_ambiguous_or_regressing_version(self):
        self.s["other_versions"] = [{"name": "v2.0", "new_since_entry": False}]
        self.assertReview("VERSION_NOT_INCREASING")
        self.s["other_versions"] = [{"name": "v0.9.1", "new_since_entry": True}]
        self.assertReview("AMBIGUOUS_VERSION")

    def test_paused_disabled_and_missing_rulesets(self):
        for state in ("disabled", "evaluate", None):
            with self.subTest(state=state):
                s = copy.deepcopy(self.s)
                s["rulesets"][0]["enforcement"] = state
                self.assertReview("RULESET_INACTIVE", s)
        self.s["rulesets"] = []
        self.assertReview("RULESET_MISSING")

    def test_paused_ruleset_blocks_even_in_progress(self):
        self.s["tag"] = None
        self.s["release"] = None
        self.s["rulesets"][0]["enforcement"] = "disabled"
        self.assertReview("RULESET_INACTIVE")

    def test_unpinned_actions(self):
        for ref in ("actions/checkout@v4", "actions/checkout@main", "actions/checkout@3d3c42e",
                    "${{ matrix.action }}", "docker://alpine:latest"):
            with self.subTest(ref=ref):
                s = copy.deepcopy(self.s)
                s["workflows"][".github/workflows/ci.yml"] = (
                    f"permissions:\n  contents: read\njobs:\n  x:\n    steps:\n      - uses: {ref}\n"
                )
                self.assertReview("UNPINNED_ACTION", s)

    def test_flow_and_quoted_uses_are_checked(self):
        for line in [
            '      - {name: checkout, uses: actions/checkout@v4}',
            '      - "uses": "actions/checkout@v4"',
            "      - 'uses': 'actions/checkout@main'",
        ]:
            with self.subTest(line=line):
                s = copy.deepcopy(self.s)
                s["workflows"][".github/workflows/ci.yml"] += line + "\n"
                self.assertReview("UNPINNED_ACTION", s)

    def test_missing_or_broad_permissions(self):
        for prefix in ("", "permissions: write-all\n", "permissions: read-all\n", "permissions:\n"):
            with self.subTest(prefix=prefix):
                s = copy.deepcopy(self.s)
                s["workflows"][".github/workflows/ci.yml"] = prefix + "jobs: {}\n"
                self.assertReview("WORKFLOW_PERMISSIONS", s)

    def test_local_composite_actions(self):
        path = ".github/workflows/ci.yml"
        self.s["workflows"][path] += "      - uses: ./.github/actions/check\n"
        self.assertReview("LOCAL_ACTION_MISSING")
        local = ".github/actions/check/action.yml"
        self.s["workflows"][local] = f"runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@{PIN}\n"
        self.assertEqual(self.decide().decision, cc.CLEAR)
        self.s["workflows"][local] = "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n"
        self.assertReview("UNPINNED_ACTION")

    def test_unpinned_container(self):
        self.s["workflows"][".github/workflows/ci.yml"] += "    container: python:3.12\n"
        self.assertReview("UNPINNED_CONTAINER")

    def test_zero_byte_spec_export(self):
        self.s["files"]["spec/export.json"] = record(b"")
        self.assertReview("ARTIFACT_EMPTY")

    def test_missing_spec_export(self):
        del self.s["files"]["spec/export.json"]
        self.assertReview("ARTIFACT_MISSING")

    def test_zero_byte_release_asset(self):
        self.s["assets"]["artifact.bin"] = record(b"")
        self.assertReview("ARTIFACT_EMPTY")

    def test_checksum_mismatch(self):
        self.s["files"]["spec/export.json"] = record(b"changed")
        self.assertReview("CHECKSUM_MISMATCH")

    def test_checksum_missing(self):
        self.s["manifests"] = []
        self.assertReview("CHECKSUM_MISSING")

    def test_invalid_checksum_manifest(self):
        self.s["manifests"][0]["error"] = "malformed"
        self.assertReview("CHECKSUM_INVALID")
        for data in (b"", b"bad line", b"a" * 64 + b"  ../escape\n"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                cc.parse_checksums(data)

    def test_symlink_and_lfs_rejected(self):
        self.s["files"]["spec/export.json"]["regular"] = False
        self.assertReview("ARTIFACT_INVALID")
        self.setUp()
        self.s["files"]["spec/export.json"]["lfs"] = True
        self.assertReview("ARTIFACT_INVALID")

    def test_attestation_required(self):
        self.s["slot"]["require_attestation"] = True
        self.assertReview("ATTESTATION_FAILED")
        good = {
            "verified": True, "sha256": self.s["assets"]["artifact.bin"]["sha256"],
            "commit": HEAD, "repo": self.s["slot"]["repo"],
        }
        self.s["attestations"]["artifact.bin"] = good
        self.assertEqual(self.decide().decision, cc.CLEAR)
        for key, value in [("verified", False), ("commit", OLD), ("sha256", "0" * 64),
                           ("repo", "HeywoodGeblomi/other")]:
            with self.subTest(key=key):
                s = copy.deepcopy(self.s)
                s["attestations"]["artifact.bin"][key] = value
                self.assertReview("ATTESTATION_FAILED", s)

    def test_gated_actions_always_require_human(self):
        for action in ("readme", "upstream_pr"):
            self.s["slot"]["pending_actions"] = [action]
            self.assertReview("GATED_ACTION_PENDING")

    def test_collection_error_and_incomplete_snapshot(self):
        self.s["errors"] = ["HTTP 403"]
        self.assertReview("EVIDENCE_UNAVAILABLE")
        self.setUp()
        del self.s["checks"]
        self.assertReview("SNAPSHOT_INVALID")

    def test_head_race_and_repository_state(self):
        self.s["head_stable"] = False
        self.assertReview("HEAD_CHANGED")
        self.setUp()
        self.s["repository"]["archived"] = True
        self.assertReview("REPOSITORY_ARCHIVED")



class ExcludedManifestTests(Base):
    """Missing files listed in EXCLUDED.md are skipped; everything else still fails."""

    BT = chr(96)

    def excluded_md(self, *paths, extra=""):
        rows = "".join("| " + self.BT + p + self.BT + " | left out |\n" for p in paths)
        return ("# Excluded\n\n| File | Reason |\n|---|---|\n" + rows + extra).encode()

    def add_missing(self, manifest_index, path):
        self.s["manifests"][manifest_index]["entries"].append({"path": path, "sha256": "0" * 64})

    def missing_details(self):
        return [d for d in self.decide().details if d.startswith("ARTIFACT_MISSING")]

    def test_excluded_missing_path_is_skipped(self):
        self.add_missing(0, "big/model.bin")
        self.s["excluded_paths"] = cc.parse_excluded(self.excluded_md("big/model.bin"))
        d = self.decide()
        self.assertEqual(d.decision, cc.CLEAR, d.details)

    def test_non_excluded_missing_path_still_fails(self):
        self.add_missing(0, "big/model.bin")
        self.add_missing(0, "other/missing.txt")
        self.s["excluded_paths"] = cc.parse_excluded(self.excluded_md("big/model.bin"))
        d = self.assertReview("ARTIFACT_MISSING")
        missing = [x for x in d.details if x.startswith("ARTIFACT_MISSING")]
        self.assertEqual(len(missing), 1, missing)
        self.assertIn("other/missing.txt", missing[0])

    def test_no_excluded_file_means_no_change(self):
        self.add_missing(0, "big/model.bin")
        self.assertNotIn("excluded_paths", self.s)
        self.assertReview("ARTIFACT_MISSING")
        self.s["excluded_paths"] = cc.parse_excluded(b"")
        self.assertReview("ARTIFACT_MISSING")

    def test_excluded_path_that_is_present_is_still_verified(self):
        self.s["manifests"][0]["entries"].append({"path": "spec/export.json", "sha256": "1" * 64})
        self.s["excluded_paths"] = ["spec/export.json"]
        self.assertReview("CHECKSUM_MISMATCH")

    def test_parse_excluded_reads_only_exact_table_paths(self):
        data = self.excluded_md(
            "v1_6/bin/tool", "./v1_6/out/a.log", "baseline_*", "out_dev/", "../escape",
            extra="Restore with " + self.BT + "scripts/fetch.sh" + self.BT + " or from " + self.BT + "figures/" + self.BT + ".\n",
        )
        self.assertEqual(cc.parse_excluded(data), {
            "exact": ["v1_6/bin/tool", "v1_6/out/a.log"],
            "folders": ["out_dev"],
            "globs": ["baseline_*"],
        })

    def rules(self, *paths, extra=""):
        self.s["excluded_paths"] = cc.parse_excluded(self.excluded_md(*paths, extra=extra))

    def test_folder_entry_matches_files_under_it(self):
        self.add_missing(0, "out_dev/run1.log")
        self.add_missing(0, "front/target/app")
        self.rules("out_dev/", "front/target/")
        d = self.decide()
        self.assertEqual(d.decision, cc.CLEAR, d.details)

    def test_glob_entry_matches(self):
        self.add_missing(0, "baseline_v1_4/bin/tool")
        self.add_missing(0, "v1_6/logs/a.log")
        self.rules("baseline_*/**", "v1_6/**/*.log")
        d = self.decide()
        self.assertEqual(d.decision, cc.CLEAR, d.details)

    def test_glob_star_does_not_cross_slash_unless_doubled(self):
        self.add_missing(0, "baseline_v1_4/bin/tool")
        self.rules("baseline_*")
        d = self.assertReview("ARTIFACT_MISSING")
        self.assertEqual(len(self.missing_details()), 1, d.details)

    def test_near_miss_does_not_match(self):
        self.add_missing(0, "out_dev2/run1.log")
        self.add_missing(0, "sub/out_dev/run1.log")
        self.add_missing(0, "baseline_v1_4")
        self.rules("out_dev/", "baseline_*/**")
        d = self.assertReview("ARTIFACT_MISSING")
        self.assertEqual(len(self.missing_details()), 3, d.details)

    def test_prose_entries_do_not_match(self):
        bt = self.BT
        prose = ("Older baseline copies (" + bt + "baseline_*" + bt + "), dev scratch runs (" + bt + "out_dev/" + bt + "), "
                 "and " + bt + "front/target/" + bt + ".\n- " + bt + "big/model.bin" + bt + "\n")
        self.add_missing(0, "baseline_v1_4/bin/tool")
        self.add_missing(0, "out_dev/run1.log")
        self.add_missing(0, "front/target/app")
        self.add_missing(0, "big/model.bin")
        self.rules(extra=prose)
        d = self.assertReview("ARTIFACT_MISSING")
        self.assertEqual(len(self.missing_details()), 4, d.details)

    def test_entries_are_anchored_to_excluded_file_location(self):
        parsed = cc.parse_excluded(self.excluded_md("baseline_*/", "target/"), "v1_6")
        self.assertEqual(parsed["folders"], ["v1_6/baseline_*", "v1_6/target"])
        self.assertTrue(cc.is_excluded("v1_6/target/app", parsed))
        self.assertFalse(cc.is_excluded("history/v1_3/target/app", parsed))

    def test_trailing_note_accepted_when_path_is_real_file(self):
        data = b"figure\n"
        self.s["files"]["figures/a.png"] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                           "regular": True, "lfs": False}
        self.s["manifests"][0]["entries"].append(
            {"path": "figures/a.png  (copy of src/a.png)", "sha256": hashlib.sha256(data).hexdigest()})
        d = self.decide()
        self.assertEqual(d.decision, cc.CLEAR, d.details)

    def test_trailing_note_mismatch_still_fails(self):
        data = b"figure\n"
        self.s["files"]["figures/a.png"] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                           "regular": True, "lfs": False}
        self.s["manifests"][0]["entries"].append(
            {"path": "figures/a.png  (copy of src/a.png)", "sha256": "2" * 64})
        self.assertReview("CHECKSUM_MISMATCH")

    def test_trailing_note_not_accepted_when_path_unknown(self):
        self.s["manifests"][0]["entries"].append(
            {"path": "figures/missing.png  (copy of src/a.png)", "sha256": "2" * 64})
        self.assertReview("ARTIFACT_MISSING")


class RosterExclusionTests(Base):
    """Per-repo excluded_missing entries in roster.toml."""

    def add_missing(self, path):
        self.s["manifests"][0]["entries"].append({"path": path, "sha256": "0" * 64})

    def missing(self):
        return [d for d in self.decide().details if d.startswith("ARTIFACT_MISSING")]

    def decide(self):
        return cc.evaluate_slot(self.s)

    def set_roster_exclusions(self, entries):
        self.s["slot"]["excluded_missing"] = entries

    def test_roster_exclusion_is_skipped(self):
        self.add_missing("history/v1_3/bin/tool")
        self.add_missing("v1_6/baseline_v1_4/run.log")
        self.set_roster_exclusions([
            {"path": "history/v1_3/", "reason": "history folder not in git"},
            {"path": "v1_6/baseline_*/**", "reason": "baseline copies out of scope"},
        ])
        d = self.decide()
        self.assertEqual(d.decision, cc.CLEAR, d.details)

    def test_missing_reason_is_rejected(self):
        for bad in ([{"path": "history/v1_3/"}], [{"path": "history/v1_3/", "reason": "  "}],
                    [{"path": "history/v1_3/", "reason": 3}]):
            r = roster_fixture()
            r["slots"][0]["excluded_missing"] = bad
            with self.assertRaises(cc.ConfigError):
                cc.validate_roster(r)
        r = roster_fixture()
        r["slots"][0]["excluded_missing"] = [{"path": "**", "reason": "too broad"}]
        with self.assertRaises(cc.ConfigError):
            cc.validate_roster(r)

    def test_non_excluded_missing_file_still_fails(self):
        self.add_missing("history/v1_3/bin/tool")
        self.add_missing("other/missing.txt")
        self.set_roster_exclusions([{"path": "history/v1_3/", "reason": "history folder not in git"}])
        self.assertReview("ARTIFACT_MISSING")
        self.assertEqual(len(self.missing()), 1, self.missing())
        self.assertIn("other/missing.txt", self.missing()[0])

    def test_excluded_but_present_file_is_still_verified(self):
        self.s["manifests"][0]["entries"].append({"path": "spec/export.json", "sha256": "1" * 64})
        self.set_roster_exclusions([{"path": "spec/", "reason": "listed"}])
        self.assertReview("CHECKSUM_MISMATCH")

    def test_roster_glob_star_does_not_cross_slash(self):
        self.add_missing("baseline_v1_4/bin/tool")
        self.set_roster_exclusions([{"path": "baseline_*", "reason": "baseline copies"}])
        self.assertReview("ARTIFACT_MISSING")
        self.assertEqual(len(self.missing()), 1)

    def test_inline_tables_parse_in_both_parsers_and_round_trip(self):
        r = roster_fixture()
        r["slots"][1]["excluded_missing"] = [{"path": "history/v1_3/", "reason": "not in git"}]
        text = cc.dump_roster(r)
        self.assertIn('excluded_missing = [{ path = "history/v1_3/", reason = "not in git" }]', text)
        for fb in (False, True):
            self.assertEqual(cc.parse_roster(text, force_fallback=fb), cc.parse_roster(text))
            parsed = cc.parse_roster(text, force_fallback=fb)
            self.assertEqual(parsed["slots"][1]["excluded_missing"], r["slots"][1]["excluded_missing"])

class SwapTests(Base):
    def test_clean_swap_promotes_fifo_and_preserves_inputs(self):
        original = copy.deepcopy(self.r)
        d = self.decide()
        new, events, reviews = cc.apply_autoswap(self.r, [d])
        self.assertEqual(self.r, original)
        self.assertEqual(reviews, [])
        self.assertEqual(len(events), 1)
        self.assertEqual(new["slots"][0]["repo"], "HeywoodGeblomi/next-1")
        self.assertEqual(new["slots"][0]["status"], "in_progress")
        self.assertEqual([q["repo"] for q in new["queue"]], ["HeywoodGeblomi/next-2"])
        self.assertEqual(new["history"][0]["repo"], "HeywoodGeblomi/slot-1")
        _, plan = cc.build_plan(self.r, [d])
        self.assertEqual(len(plan["kickoffs"]), 1)
        self.assertIn("HeywoodGeblomi/next-1", plan["board"])

    def test_multiple_slots_consume_distinct_queue_entries(self):
        d1 = self.decide()
        s2 = snapshot(self.r["slots"][1])
        s2["candidates"] = self.s["candidates"]
        d2 = cc.evaluate_slot(s2)
        new, events, reviews = cc.apply_autoswap(self.r, [d2, d1])
        self.assertEqual([e["incoming"] for e in events],
                         ["HeywoodGeblomi/next-1", "HeywoodGeblomi/next-2"])
        self.assertEqual(new["queue"], [])

    def test_review_does_not_swap(self):
        self.s["rulesets"][0]["enforcement"] = "disabled"
        new, events, reviews = cc.apply_autoswap(self.r, [self.decide()])
        self.assertEqual(events, [])
        self.assertEqual(new["slots"][0]["repo"], self.r["slots"][0]["repo"])
        self.assertEqual(new["queue"], self.r["queue"])
        self.assertEqual(reviews[0]["labels"], ["needs-human-review"])

    def test_empty_queue_retains_cleared_slot(self):
        self.r["queue"] = []
        new, events, reviews = cc.apply_autoswap(self.r, [self.decide()])
        self.assertEqual(events, [])
        self.assertEqual(new["slots"][0]["status"], "cleared")
        self.assertEqual(new["slots"][0]["repo"], "HeywoodGeblomi/slot-1")
        self.assertEqual(reviews[0]["codes"], ["QUEUE_EMPTY"])

    def test_ineligible_incoming_repository(self):
        for change, code in [
            ({"archived": True}, "INCOMING_ARCHIVED"),
            ({"visibility": "private"}, "INCOMING_VISIBILITY_MISMATCH"),
            ({"default_branch": "master"}, "INCOMING_BRANCH_MISMATCH"),
            ({"full_name": "HeywoodGeblomi/renamed"}, "INCOMING_MISMATCH"),
        ]:
            with self.subTest(change=change):
                s = copy.deepcopy(self.s)
                s["candidates"]["HeywoodGeblomi/next-1"].update(change)
                new, events, reviews = cc.apply_autoswap(self.r, [cc.evaluate_slot(s)])
                self.assertEqual(events, [])
                self.assertIn(code, reviews[0]["codes"])
                self.assertEqual(new["queue"], self.r["queue"])

    def test_unavailable_incoming_repository(self):
        self.s["candidates"] = {}
        _, events, reviews = cc.apply_autoswap(self.r, [self.decide()])
        self.assertFalse(events)
        self.assertIn("INCOMING_UNAVAILABLE", reviews[0]["codes"])

    def test_idempotent_replay(self):
        d = self.decide()
        new, _, _ = cc.apply_autoswap(self.r, [d])
        again, events, reviews = cc.apply_autoswap(new, [d])
        self.assertEqual(again, new)
        self.assertEqual(events, [])
        self.assertEqual(reviews, [])

    def test_idempotent_review(self):
        self.r["queue"] = []
        new, _, _ = cc.apply_autoswap(self.r, [self.decide()])
        s = copy.deepcopy(self.s)
        s["slot"] = copy.deepcopy(new["slots"][0])
        again, events, _ = cc.apply_autoswap(new, [cc.evaluate_slot(s)])
        self.assertEqual(again, new)
        self.assertEqual(events, [])

    def test_changed_configuration_rejects_stale_decision(self):
        d = self.decide()
        self.r["slots"][0]["target_tag"] = "v1.1.0"
        _, events, reviews = cc.apply_autoswap(self.r, [d])
        self.assertEqual(events, [])
        self.assertEqual(reviews[0]["codes"], ["STALE_DECISION"])

    def test_duplicate_decisions_rejected(self):
        d = self.decide()
        with self.assertRaises(cc.ConfigError):
            cc.apply_autoswap(self.r, [d, d])

    def test_kickoffs_can_be_disabled(self):
        self.r["create_kickoff_issues"] = False
        _, plan = cc.build_plan(self.r, [self.decide()])
        self.assertEqual(plan["kickoffs"], [])


class CLITests(Base):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "check_clearance.py"), *map(str, args)],
            capture_output=True, text=True, cwd=ROOT,
        )

    def test_cli_dry_run_apply_and_repeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            roster = tmp / "roster.toml"
            board = tmp / "BOARD.md"
            plan = tmp / "swap_plan.json"
            snap = tmp / "snapshot.json"
            roster.write_text(cc.dump_roster(self.r))
            snaps = [snapshot(s) for s in self.r["slots"]]
            for s in snaps[1:]:
                s["tag"] = None
                s["release"] = None
            snap.write_text(json.dumps({
                "schema_version": 1, "slots": snaps, "candidates": self.s["candidates"],
            }))
            before = roster.read_text()
            p = self.run_cli("--roster", roster, "--validate")
            self.assertEqual(p.returncode, 0, p.stderr)
            p = self.run_cli("--roster", roster, "--dry-run", "--snapshot", snap, "--output-json", plan)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(roster.read_text(), before)
            self.assertFalse(board.exists())
            p = self.run_cli("--roster", roster, "--apply", "--snapshot", snap,
                             "--write-board", board, "--output-json", plan)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(cc.load_roster(roster)["slots"][0]["repo"], "HeywoodGeblomi/next-1")
            self.assertEqual(board.read_text(), cc.render_board(cc.load_roster(roster)))
            applied = roster.read_text()
            # Replaying a snapshot collected for the old roster fails closed.
            p = self.run_cli("--roster", roster, "--apply", "--snapshot", snap, "--write-board", board)
            self.assertEqual(p.returncode, 2)
            self.assertEqual(roster.read_text(), applied)
            p = self.run_cli("--roster", roster, "--check-board", "--board", board)
            self.assertEqual(p.returncode, 0, p.stderr)
            board.write_text("stale\n")
            p = self.run_cli("--roster", roster, "--check-board", "--board", board)
            self.assertEqual(p.returncode, 1)

    def test_cli_invalid_config_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "roster.toml"
            p.write_text("schema_version = 2\n")
            result = self.run_cli("--roster", p, "--validate")
            self.assertEqual(result.returncode, 2)

    def test_committed_board_and_workflows(self):
        r = cc.load_roster(ROOT / "roster.toml")
        self.assertEqual((ROOT / "BOARD.md").read_text(), cc.render_board(r))
        for path in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
            issues, _ = cc.scan_workflow(str(path.relative_to(ROOT)), path.read_text())
            self.assertEqual(issues, [])


class FakeAPI:
    def __init__(self):
        self.calls = []
        self.prs = []
        self.issues = []
        self.files = {}
        self.branch = None

    def get(self, path, missing_ok=False):
        self.calls.append(("GET", path, None))
        if path == "/repos/HeywoodGeblomi/tracker":
            return {"full_name": "HeywoodGeblomi/tracker", "archived": False,
                    "visibility": "public", "default_branch": "main"}
        if path.endswith("/git/ref/heads/main"):
            return {"object": {"sha": HEAD}}
        if "/git/ref/heads/" in path:
            return {"object": {"sha": OLD}} if self.branch else None
        if "/git/commits/" in path:
            return {"tree": {"sha": "c" * 40}}
        if "/labels/" in path:
            return {"name": path.rsplit("/", 1)[-1]}
        raise AssertionError(path)

    def pages(self, path, key=None, stop=None):
        self.calls.append(("GET", path, None))
        if "/pulls?" in path:
            return copy.deepcopy(self.prs)
        if "/issues?" in path:
            return copy.deepcopy(self.issues)
        raise AssertionError(path)

    def request(self, path, *, method="GET", body=None, **kwargs):
        self.calls.append((method, path, copy.deepcopy(body)))
        if path.endswith("/git/trees"):
            return {"sha": "d" * 40}
        if path.endswith("/git/commits"):
            return {"sha": OLD}
        if path.endswith("/git/refs"):
            self.branch = body["ref"]
            return {}
        if path.endswith("/pulls"):
            pr = {
                "number": 1, "state": "open", "html_url": "https://github.com/HeywoodGeblomi/tracker/pull/1",
                "head": {"ref": body["head"], "repo": {"full_name": "HeywoodGeblomi/tracker"}},
            }
            self.prs.append(pr)
            return pr
        if path.endswith("/labels"):
            return []
        if path.endswith("/issues"):
            issue = dict(body, html_url="https://github.com/HeywoodGeblomi/tracker/issues/2")
            self.issues.append(issue)
            return issue
        raise AssertionError((method, path))


class PublisherTests(Base):
    def setUp(self):
        super().setUp()
        self.api = FakeAPI()
        self.repo = "HeywoodGeblomi/tracker"

    def writes(self):
        return [c for c in self.api.calls if c[0] != "GET"]

    def test_dry_run_never_writes(self):
        _, plan = cc.build_plan(self.r, [self.decide()])
        result = pp.publish(self.api, self.repo, self.r, plan, dry_run=True)
        self.assertEqual(result["action"], "dry-run")
        self.assertEqual(self.api.calls, [])

    def test_publish_creates_one_tracking_pr(self):
        _, plan = cc.build_plan(self.r, [self.decide()])
        result = pp.publish(self.api, self.repo, self.r, plan, dry_run=False, expected_base=HEAD)
        self.assertEqual(result["action"], "created-pr")
        for _, path, body in self.writes():
            self.assertTrue(path.startswith("/repos/HeywoodGeblomi/tracker/"))
            if path.endswith("/git/trees"):
                self.assertEqual({x["path"] for x in body["tree"]}, {"roster.toml", "BOARD.md"})
            if path.endswith("/git/commits"):
                self.assertEqual(body["author"], pp.AUTHOR)
        count = len(self.writes())
        result = pp.publish(self.api, self.repo, self.r, plan, dry_run=False, expected_base=HEAD)
        self.assertEqual(result["action"], "existing-open-pr")
        self.assertEqual(len(self.writes()), count)

    def test_review_label_and_closed_pr_not_reopened(self):
        self.r["queue"] = []
        _, plan = cc.build_plan(self.r, [self.decide()])
        pp.publish(self.api, self.repo, self.r, plan, dry_run=False)
        labels = [body["labels"] for _, path, body in self.writes() if path.endswith("/issues/1/labels")]
        self.assertIn("needs-human-review", labels[0])
        self.api.prs[0]["state"] = "closed"
        result = pp.publish(self.api, self.repo, self.r, plan, dry_run=False)
        self.assertEqual(result["action"], "previous-pr")

    def test_stale_or_tampered_plan_rejected(self):
        _, plan = cc.build_plan(self.r, [self.decide()])
        bad = copy.deepcopy(plan)
        bad["board"] = "tampered"
        with self.assertRaises(cc.ConfigError):
            pp.publish(self.api, self.repo, self.r, bad, dry_run=False)
        with self.assertRaises(cc.ConfigError):
            pp.publish(self.api, self.repo, self.r, plan, dry_run=False, expected_base=OLD)
        self.assertEqual(self.writes(), [])

    def test_kickoff_reconciliation_is_idempotent(self):
        new, _, _ = cc.apply_autoswap(self.r, [self.decide()])
        first = pp.reconcile_kickoffs(self.api, self.repo, new, dry_run=False)
        second = pp.reconcile_kickoffs(self.api, self.repo, new, dry_run=False)
        self.assertEqual(len(first["created"]), 1)
        self.assertEqual(second["created"], [])


if __name__ == "__main__":
    unittest.main()
