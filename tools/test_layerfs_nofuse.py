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
        nf.save_meta(self.root, {"version": nf.VERSION, "project": "p", "branch": "b", "base": base,
                                 "exclude": [".git"], "entries": nf.scan(self.root)})

    def test_unchanged_does_not_call_layerfs(self):
        self.seed()
        with mock.patch.object(nf, "run_layerfs") as run:
            self.assertEqual(nf.commit(self.args)["status"], "unchanged")
        run.assert_not_called()

    def test_commit_passes_unchanged_since_base_and_updates_metadata(self):
        self.seed()
        with open(os.path.join(self.root, "a"), "w") as fh:
            fh.write("2")
        with mock.patch.object(nf, "run_layerfs", return_value={"commit": "c2"}) as run:
            nf.commit(self.args)
        argv = run.call_args[0][0]
        self.assertEqual(argv[1:5], ["file", "apply", "p", "b"])
        self.assertEqual(argv[argv.index("--unchanged-since") + 1], "c1")
        self.assertNotIn("--expected", argv)
        self.assertIn("--json", argv)
        self.assertEqual(argv[argv.index("--caller") + 1], "me")
        meta = nf.load_meta(self.root)
        self.assertEqual(meta["base"], "c2")
        self.assertEqual(meta["entries"]["a"]["sha256"], sha(b"2"))

    def test_failed_apply_keeps_metadata(self):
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


def write(root, rel, data):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(data)


def read(root, rel):
    with open(os.path.join(root, rel)) as fh:
        return fh.read()


class ScanReuseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.addCleanup(self.tmp.cleanup)

    def test_hash_reused_only_when_size_and_mtime_match(self):
        write(self.root, "a", "hello")
        first = nf.scan(self.root)
        self.assertIn("size", first["a"])
        self.assertIn("mtime_ns", first["a"])
        with mock.patch.object(nf, "_sha256", side_effect=AssertionError("rehashed")):
            self.assertEqual(nf.scan(self.root, first), first)
        stale = {"a": {**first["a"], "mtime_ns": first["a"]["mtime_ns"] + 1}}
        with mock.patch.object(nf, "_sha256", return_value="x") as h:
            self.assertEqual(nf.scan(self.root, stale)["a"]["sha256"], "x")
        h.assert_called_once()
        notfile = {"a": {"kind": "dir", "mode": 0o755}}
        with mock.patch.object(nf, "_sha256", return_value="y") as h:
            nf.scan(self.root, notfile)
        h.assert_called_once()

    def test_git_excluded_at_every_level_by_default_and_explicit_excludes(self):
        write(self.root, ".git/x", "1")
        write(self.root, "sub/.git/x", "1")
        write(self.root, "sub/keep", "1")
        write(self.root, "node_modules/y", "1")
        write(self.root, "sub/cache/z", "1")
        self.assertEqual(set(nf.scan(self.root)), {"sub", "sub/keep", "node_modules", "node_modules/y",
                                                    "sub/cache", "sub/cache/z"})
        got = set(nf.scan(self.root, None, [".git", "node_modules", "sub/cache"]))
        self.assertEqual(got, {"sub", "sub/keep"})

    def test_checkout_stores_excludes_and_validates(self):
        write(self.root, "a", "1")
        write(self.root, "skip/b", "1")
        args = SimpleNamespace(layerfs="layerfs", caller=None, directory=self.root, project="p",
                               branch="b", exclude=["skip"])
        with mock.patch.object(nf, "run_layerfs", return_value={"commit": "c1"}):
            nf.checkout(args)
        meta = nf.load_meta(self.root)
        self.assertEqual(meta["exclude"], [".git", "skip"])
        self.assertEqual(set(meta["entries"]), {"a"})
        for bad in ("../x", "/abs", "a//b", ""):
            args.exclude = [bad]
            with mock.patch.object(nf, "run_layerfs", return_value={"commit": "c1"}) as run:
                with self.assertRaises(nf.NofuseError, msg=bad):
                    nf.checkout(args)
            run.assert_not_called()


class CommitFlowTest(CommandTest):
    def test_plan_is_streamed_valid_json_file(self):
        self.seed()
        for i in range(3):
            write(self.root, f"n{i}", str(i))
        seen = {}

        def fake(argv):
            plan = argv[argv.index("--from") + 1]
            with open(plan) as fh:
                seen["plan"] = json.load(fh)
            return {"commit": "c2"}

        with mock.patch.object(nf, "build_changes", side_effect=AssertionError("list built")), \
                mock.patch.object(nf, "run_layerfs", side_effect=fake):
            self.assertEqual(nf.commit(self.args)["changes"], 3)
        self.assertEqual([c["path"] for c in seen["plan"]], ["/n0", "/n1", "/n2"])

    def test_write_plan_accepts_a_generator_and_empty(self):
        import io
        buf = io.StringIO()
        self.assertEqual(nf.write_plan(buf, (c for c in [{"op": "rm", "path": "/a"}])), 1)
        self.assertEqual(json.loads(buf.getvalue()), [{"op": "rm", "path": "/a"}])
        buf = io.StringIO()
        self.assertEqual(nf.write_plan(buf, iter(())), 0)
        self.assertEqual(json.loads(buf.getvalue()), [])

    def test_same_path_conflict_is_the_apply_conflict_and_keeps_local_state(self):
        self.seed()
        write(self.root, "a", "2")
        before = nf.load_meta(self.root)
        with mock.patch.object(nf, "run_layerfs", side_effect=nf.NofuseError("Conflict: /a changed")):
            with self.assertRaises(nf.NofuseError):
                nf.commit(self.args)
        self.assertEqual(nf.load_meta(self.root), before)
        self.assertTrue(os.path.lexists(os.path.join(self.root, nf.JOURNAL)))  # never replayed; sync clears it
        self.assertEqual(read(self.root, "a"), "2")

    def test_second_commit_never_overwrites_what_the_first_one_landed_on(self):
        # c1 -> theirs (changes a, d/x) -> ours (changes b): base moves past `theirs`, the folder does not
        write(self.root, "b", "1")
        write(self.root, "d/x", "1")
        self.seed()
        write(self.root, "b", "mine")
        calls = []

        def fake(argv):
            calls.append(argv[1:3])
            if argv[1:3] == ["file", "apply"]:
                base = argv[argv.index("--unchanged-since") + 1]
                return {"commit": "ours" if base == "c1" else "ours2", "parent": "theirs" if base == "c1" else base}
            self.assertEqual(argv[1:7], ["commit", "diff", "p", "theirs", "--from", "c1"])
            if "--cursor" not in argv:
                return {"items": [{"path": "/a", "change": "modified"}, {"path": "/b2", "change": "mtime"}],
                        "next_cursor": "n"}
            return {"items": [{"path": "/d/x", "change": "removed"}]}

        with mock.patch.object(nf, "run_layerfs", side_effect=fake):
            nf.commit(self.args)
            self.assertEqual(nf.load_meta(self.root)["unseen"], ["a", "d/x"])
            calls.clear()
            write(self.root, "a", "2")
            with self.assertRaisesRegex(nf.NofuseError, "sync"):
                nf.commit(self.args)
            self.assertEqual(calls, [])
            write(self.root, "a", "1")
            write(self.root, "b", "again")  # a path nobody else touched still goes
            self.assertEqual(nf.commit(self.args)["status"], "committed")

    def test_symlink_commit_rejected_without_apply(self):
        self.seed()
        os.symlink("a", os.path.join(self.root, "new"))
        with mock.patch.object(nf, "run_layerfs") as run:
            with self.assertRaises(nf.NofuseError):
                nf.commit(self.args)
        run.assert_not_called()
        os.unlink(os.path.join(self.root, "new"))
        os.symlink("a", os.path.join(self.root, "ln"))
        nf.save_meta(self.root, {**nf.load_meta(self.root), "entries": nf.scan(self.root)})
        os.unlink(os.path.join(self.root, "ln"))
        os.symlink("b", os.path.join(self.root, "ln"))
        with mock.patch.object(nf, "run_layerfs") as run:
            with self.assertRaises(nf.NofuseError):
                nf.commit(self.args)
        run.assert_not_called()

    def test_journal_recovery_after_metadata_save_failure(self):
        self.seed()
        write(self.root, "a", "2")
        real_save = nf.save_meta

        def flaky(root, meta, name=nf.META):
            if name == nf.META:
                raise OSError("disk full")
            return real_save(root, meta, name)

        with mock.patch.object(nf, "run_layerfs", return_value={"commit": "c2"}) as run, \
                mock.patch.object(nf, "save_meta", side_effect=flaky):
            with self.assertRaises(OSError):
                nf.commit(self.args)
        self.assertEqual(run.call_count, 1)
        self.assertTrue(os.path.lexists(os.path.join(self.root, nf.JOURNAL)))
        self.assertEqual(nf.load_meta(self.root)["base"], "c1")

        def fake(argv):
            if argv[1:3] == ["project", "export"]:
                write(argv[4], "a", "2")
                return {"commit": "c2"}
            raise AssertionError(f"unexpected call {argv}")

        with mock.patch.object(nf, "run_layerfs", side_effect=fake) as run:
            self.assertEqual(nf.commit(self.args), {"status": "recovered", "commit": "c2"})
        self.assertNotIn("file", [c[0][0][1] for c in run.call_args_list])
        meta = nf.load_meta(self.root)
        self.assertEqual((meta["base"], meta["entries"]["a"]["sha256"]), ("c2", sha(b"2")))
        self.assertFalse(os.path.lexists(os.path.join(self.root, nf.JOURNAL)))

    def test_journal_with_different_remote_stays_and_errors(self):
        self.seed()
        write(self.root, "a", "2")
        nf.save_meta(self.root, {"old_base": "c1", "entries": nf.scan(self.root)}, nf.JOURNAL)

        def fake(argv):
            write(argv[4], "a", "3")  # someone else's later commit
            return {"commit": "c3"}

        with mock.patch.object(nf, "run_layerfs", side_effect=fake):
            with self.assertRaises(nf.NofuseError):
                nf.commit(self.args)
        self.assertTrue(os.path.lexists(os.path.join(self.root, nf.JOURNAL)))
        self.assertEqual(nf.load_meta(self.root)["base"], "c1")


class CallerFlagTest(CommandTest):
    def test_caller_accepted_before_and_after_command(self):
        self.seed()
        write(self.root, "a", "2")
        for argv in (["--caller", "me", "commit", self.root], ["commit", self.root, "--caller", "me"]):
            nf.save_meta(self.root, {**nf.load_meta(self.root), "base": "c1"})
            with mock.patch.object(nf, "run_layerfs", return_value={"commit": "c2"}) as run:
                self.assertEqual(nf.main(["--layerfs", "layerfs", *argv]), 0)
            a = run.call_args[0][0]
            self.assertEqual(a[a.index("--caller") + 1], "me")
            write(self.root, "a", "3")


class SyncTest(CommandTest):
    def run_sync(self, remote_files, head="c2", remote_links=()):
        def fake(argv):
            assert argv[1:3] == ["project", "export"], argv
            for rel, data in remote_files.items():
                write(argv[4], rel, data)
            for rel, target in remote_links:
                os.symlink(target, os.path.join(argv[4], rel))
            return {"commit": head}

        with mock.patch.object(nf, "run_layerfs", side_effect=fake):
            return nf.sync(self.args)

    def seed_two(self):
        write(self.root, "a", "1")
        write(self.root, "b", "1")
        write(self.root, "c", "1")
        nf.save_meta(self.root, {"version": nf.VERSION, "project": "p", "branch": "b", "base": "c1",
                                 "exclude": [".git"], "entries": nf.scan(self.root)})

    def test_remote_only_taken_local_only_kept_conflict_not_overwritten(self):
        self.seed_two()
        write(self.root, "b", "local")      # local-only
        write(self.root, "c", "mine")       # both change
        res = self.run_sync({"a": "remote", "b": "1", "c": "theirs", "new/f": "n"})
        self.assertEqual(res, {"status": "conflicts", "base": "c2", "conflicts": ["c"]})
        self.assertEqual(read(self.root, "a"), "remote")
        self.assertEqual(read(self.root, "new/f"), "n")
        self.assertEqual(read(self.root, "b"), "local")
        self.assertEqual(read(self.root, "c"), "mine")
        meta = nf.load_meta(self.root)
        self.assertEqual(meta["base"], "c2")
        self.assertEqual(meta["entries"]["c"]["sha256"], sha(b"theirs"))
        # the next commit resolves it: local c and b are sent
        with mock.patch.object(nf, "run_layerfs", return_value={"commit": "c3"}) as run:
            nf.commit(self.args)
        plan_paths = run.call_args[0][0]
        self.assertEqual(plan_paths[plan_paths.index("--unchanged-since") + 1], "c2")

    def test_clean_sync_and_remote_delete(self):
        self.seed_two()
        res = self.run_sync({"a": "1", "b": "1"})  # c deleted remotely
        self.assertEqual(res, {"status": "synced", "base": "c2", "conflicts": []})
        self.assertFalse(os.path.lexists(os.path.join(self.root, "c")))
        self.assertEqual(nf.commit(self.args)["status"], "unchanged")

    def test_conflict_exit_code_is_one_with_json(self):
        self.seed_two()
        write(self.root, "a", "mine")
        import contextlib
        import io
        out = io.StringIO()
        with mock.patch.object(nf, "run_layerfs", side_effect=lambda argv: (
                [write(argv[4], r, "theirs" if r == "a" else "1") for r in "abc"], {"commit": "c2"})[1]):
            with contextlib.redirect_stdout(out):
                code = nf.main(["--layerfs", "layerfs", "sync", self.root])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["conflicts"], ["a"])

    def test_remote_dir_delete_with_local_child_is_conflict_and_kept(self):
        write(self.root, "d/x", "1")
        write(self.root, "a", "1")
        nf.save_meta(self.root, {"version": nf.VERSION, "project": "p", "branch": "b", "base": "c1",
                                 "exclude": [".git"], "entries": nf.scan(self.root)})
        write(self.root, "d/y", "local")  # local-only new child
        res = self.run_sync({"a": "1"})   # remote deleted d and d/x
        self.assertEqual(res, {"status": "conflicts", "base": "c2", "conflicts": ["d"]})
        self.assertEqual(read(self.root, "d/y"), "local")
        self.assertFalse(os.path.lexists(os.path.join(self.root, "d", "x")))
        meta = nf.load_meta(self.root)
        # metadata follows the remote tree (d gone), so the next commit sends d and d/y as new
        self.assertEqual(set(meta["entries"]), {"a"})
        self.assertEqual(meta["base"], "c2")

    def test_symlink_create_change_delete(self):
        self.seed_two()
        os.symlink("x", os.path.join(self.root, "change"))
        os.symlink("x", os.path.join(self.root, "gone"))
        nf.save_meta(self.root, {**nf.load_meta(self.root), "entries": nf.scan(self.root)})
        res = self.run_sync({"a": "1", "b": "1", "c": "1"}, remote_links=[("new", "t"), ("change", "y")])
        self.assertEqual(res["conflicts"], [])
        self.assertEqual(os.readlink(os.path.join(self.root, "new")), "t")
        self.assertEqual(os.readlink(os.path.join(self.root, "change")), "y")
        self.assertFalse(os.path.lexists(os.path.join(self.root, "gone")))

    def test_sync_never_writes_through_a_local_symlink(self):
        self.seed_two()
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        os.symlink(outside.name, os.path.join(self.root, "d"))
        res = self.run_sync({"a": "1", "b": "1", "c": "1", "d/f": "x"})
        self.assertEqual(os.listdir(outside.name), [])
        self.assertEqual(res["conflicts"], ["d", "d/f"])


if __name__ == "__main__":
    unittest.main()
