import hashlib
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layerfs_nofuse as nf  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


def f(data, mode=0o644):
    return {"kind": "file", "mode": mode, "sha256": sha(data)}


def d(mode=0o755):
    return {"kind": "dir", "mode": mode}


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.addCleanup(self.tmp.cleanup)

    def test_manifest_has_kinds_and_skips_metadata(self):
        os.mkdir(os.path.join(self.root, "a"))
        with open(os.path.join(self.root, "a", "x"), "wb") as fh:
            fh.write(b"hi")
        os.symlink("a/x", os.path.join(self.root, "ln"))
        open(os.path.join(self.root, nf.META), "w").close()
        got = nf.scan(self.root)
        self.assertEqual(set(got), {"a", "a/x", "ln"})
        self.assertEqual(got["a/x"]["sha256"], sha(b"hi"))
        self.assertEqual(got["ln"], {"kind": "symlink", "target": "a/x"})

    def test_special_file_rejected(self):
        os.mkfifo(os.path.join(self.root, "pipe"))
        with self.assertRaises(nf.NofuseError):
            nf.scan(self.root)

    def test_symlinked_root_rejected(self):
        link = os.path.join(self.root, "link")
        os.symlink(self.root, link)
        with self.assertRaises(nf.NofuseError):
            nf.scan(link)

    def test_unsafe_relative_paths_rejected(self):
        for bad in ("/abs", "a/../b", "a//b", "a\0b", ""):
            with self.assertRaises(nf.NofuseError, msg=bad):
                nf.check_rel(bad)


class DiffTest(unittest.TestCase):
    def test_no_difference_gives_no_changes(self):
        old = {"a": f(b"1"), "d": d()}
        self.assertEqual(nf.build_changes(old, dict(old), lambda r: b""), [])

    def test_text_and_binary_content_encoding(self):
        new = {"t": f(b"text"), "b": f(b"\xff\x00")}
        data = {"t": b"text", "b": b"\xff\x00"}
        got = {c["path"]: c for c in nf.build_changes({}, new, data.__getitem__)}
        self.assertEqual(got["/t"]["content"], "text")
        self.assertEqual(got["/b"]["content"], {"base64": "/wA="})
        self.assertEqual(got["/t"]["mode"], "0644")

    def test_mode_only_change_is_chmod(self):
        got = nf.build_changes({"a": f(b"1", 0o644)}, {"a": f(b"1", 0o755)}, lambda r: b"")
        self.assertEqual(got, [{"op": "chmod", "path": "/a", "mode": "0755"}])

    def test_deletion_order_files_then_dirs_deepest_first(self):
        old = {"a": d(), "a/b": d(), "a/b/x": f(b"1"), "a/y": f(b"2")}
        got = [c["path"] for c in nf.build_changes(old, {}, lambda r: b"")]
        self.assertEqual(got, ["/a/b/x", "/a/y", "/a/b", "/a"])

    def test_new_dirs_parent_first_before_writes(self):
        new = {"a": d(), "a/b": d(), "a/b/x": f(b"1")}
        ops = [(c["op"], c["path"]) for c in nf.build_changes({}, new, lambda r: b"1")]
        self.assertEqual(ops, [("mkdir", "/a"), ("mkdir", "/a/b"), ("write", "/a/b/x")])

    def test_file_to_dir_removes_then_makes(self):
        ops = [(c["op"], c["path"]) for c in nf.build_changes({"a": f(b"1")}, {"a": d()}, lambda r: b"")]
        self.assertEqual(ops, [("rm", "/a"), ("mkdir", "/a")])

    def test_symlink_replaced_by_file_allowed(self):
        old = {"a": {"kind": "symlink", "target": "z"}}
        ops = [(c["op"], c["path"]) for c in nf.build_changes(old, {"a": f(b"1")}, lambda r: b"1")]
        self.assertEqual(ops, [("rm", "/a"), ("write", "/a")])

    def test_symlink_removal_allowed_and_unchanged_symlink_ignored(self):
        link = {"kind": "symlink", "target": "z"}
        self.assertEqual(nf.build_changes({"l": link}, {}, lambda r: b""),
                         [{"op": "rm", "path": "/l"}])
        self.assertEqual(nf.build_changes({"l": link}, {"l": dict(link)}, lambda r: b""), [])

    def test_new_or_retargeted_symlink_rejected(self):
        link = {"kind": "symlink", "target": "z"}
        with self.assertRaises(nf.NofuseError):
            nf.build_changes({}, {"l": link}, lambda r: b"")
        with self.assertRaises(nf.NofuseError):
            nf.build_changes({"l": {"kind": "symlink", "target": "y"}}, {"l": link}, lambda r: b"")
        with self.assertRaises(nf.NofuseError):
            nf.build_changes({"l": f(b"1")}, {"l": link}, lambda r: b"")

    def test_file_changed_while_committing_rejected(self):
        with self.assertRaises(nf.NofuseError):
            nf.build_changes({}, {"a": f(b"1")}, lambda r: b"2")


class CommandTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.addCleanup(self.tmp.cleanup)
        self.args = SimpleNamespace(layerfs="layerfs", caller="me", directory=self.root, message="m")

    def seed(self, base="c1"):
        with open(os.path.join(self.root, "a"), "w") as fh:
            fh.write("1")
        nf.save_meta(self.root, {"version": 1, "project": "p", "branch": "b", "base": base,
                                 "entries": nf.scan(self.root)})

    def test_unchanged_does_not_call_layerfs(self):
        self.seed()
        with mock.patch.object(nf, "run_layerfs") as run:
            self.assertEqual(nf.commit(self.args)["status"], "unchanged")
        run.assert_not_called()

    def test_commit_passes_expected_base_and_updates_metadata(self):
        self.seed()
        with open(os.path.join(self.root, "a"), "w") as fh:
            fh.write("2")
        with mock.patch.object(nf, "run_layerfs", return_value={"commit": "c2"}) as run:
            nf.commit(self.args)
        argv = run.call_args[0][0]
        self.assertEqual(argv[1:5], ["file", "apply", "p", "b"])
        self.assertEqual(argv[argv.index("--expected") + 1], "c1")
        self.assertIn("--json", argv)
        self.assertEqual(argv[argv.index("--caller") + 1], "me")
        meta = nf.load_meta(self.root)
        self.assertEqual(meta["base"], "c2")
        self.assertEqual(meta["entries"]["a"]["sha256"], sha(b"2"))

    def test_stale_expected_failure_keeps_metadata(self):
        self.seed()
        with open(os.path.join(self.root, "a"), "w") as fh:
            fh.write("2")
        before = nf.load_meta(self.root)
        with mock.patch.object(nf, "run_layerfs", side_effect=nf.NofuseError("stale")):
            with self.assertRaises(nf.NofuseError):
                nf.commit(self.args)
        self.assertEqual(nf.load_meta(self.root), before)
        with open(os.path.join(self.root, "a")) as fh:
            self.assertEqual(fh.read(), "2")

    def test_checkout_writes_metadata_with_exported_commit(self):
        with open(os.path.join(self.root, "a"), "w") as fh:
            fh.write("1")
        args = SimpleNamespace(layerfs="layerfs", caller=None, directory=self.root, project="p", branch="b")
        with mock.patch.object(nf, "run_layerfs", return_value={"commit": "c9"}) as run:
            nf.checkout(args)
        argv = run.call_args[0][0]
        self.assertEqual(argv[1:4], ["project", "export", "p"])
        self.assertNotIn("--caller", argv)
        meta = nf.load_meta(self.root)
        self.assertEqual((meta["base"], list(meta["entries"])), ("c9", ["a"]))


if __name__ == "__main__":
    unittest.main()
