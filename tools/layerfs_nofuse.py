#!/usr/bin/env python3
"""Check a Branch out to an ordinary directory and commit it back, without FUSE.

For containers with no /dev/fuse or CAP_SYS_ADMIN. `checkout` runs
`layerfs project export`; `commit` diffs the directory against the manifest
saved at checkout and sends one `layerfs file apply`. Standard library only.

Limits (each a refusal, never a silent skip): regular files, directories and
symlinks only; a symlink can be checked out, kept or removed but not created
or retargeted; the manifest keeps no owner, time or link count.
"""
import argparse
import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

META = ".layerfs-nofuse.json"
VERSION = 1


class NofuseError(Exception):
    pass


def check_rel(rel):
    """A relative POSIX path with no empty, `.` or `..` part and no NUL."""
    parts = rel.split("/")
    if not rel or "\0" in rel or rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise NofuseError(f"unsafe path: {rel!r}")
    return rel


def _sha256(path):
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def scan(root):
    """The manifest of `root`: {relative path: entry}, via lstat, never following links."""
    if not stat.S_ISDIR(os.lstat(root).st_mode):
        raise NofuseError("directory is not a real directory")
    entries = {}

    def walk(abs_dir, rel_dir):
        for item in sorted(os.scandir(abs_dir), key=lambda e: e.name):
            rel = f"{rel_dir}/{item.name}" if rel_dir else item.name
            if not rel_dir and item.name == META:
                continue
            try:
                item.name.encode("utf-8")
            except UnicodeEncodeError:
                raise NofuseError(f"name is not valid UTF-8: {rel!r}") from None
            check_rel(rel)
            st = os.lstat(item.path)
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                entries[rel] = {"kind": "symlink", "target": os.readlink(item.path)}
            elif stat.S_ISDIR(st.st_mode):
                entries[rel] = {"kind": "dir", "mode": mode}
                walk(item.path, rel)
            elif stat.S_ISREG(st.st_mode):
                entries[rel] = {"kind": "file", "mode": mode, "sha256": _sha256(item.path)}
            else:
                raise NofuseError(f"special file not supported: {rel}")

    walk(root, "")
    return entries


def _octal(mode):
    return f"{mode:04o}"


def _content(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(data).decode("ascii")}


def build_changes(old, new, read):
    """The file.apply list taking manifest `old` to `new`; `read(rel)` gives a file's bytes."""
    removed, mkdirs, writes, chmods = [], [], [], []
    for rel, n in new.items():
        o = old.get(rel)
        if n["kind"] == "symlink":
            if o is None or o["kind"] != "symlink" or o["target"] != n["target"]:
                raise NofuseError(f"cannot create or change a symlink: {rel}")
            continue
        if o is not None and o["kind"] != n["kind"]:
            removed.append(rel)
            o = None
        if n["kind"] == "dir":
            if o is None:
                mkdirs.append(rel)
            elif o["mode"] != n["mode"]:
                chmods.append((rel, n["mode"]))
        elif o is None or o["sha256"] != n["sha256"]:
            data = read(rel)
            if hashlib.sha256(data).hexdigest() != n["sha256"]:
                raise NofuseError(f"file changed during commit: {rel}")
            writes.append((rel, n["mode"], data))
        elif o["mode"] != n["mode"]:
            chmods.append((rel, n["mode"]))
    removed += [rel for rel in old if rel not in new]

    def depth(rel):
        return rel.count("/")

    # files and symlinks first, then directories deepest-first
    removed.sort(key=lambda r: (old[r]["kind"] == "dir", -depth(r) if old[r]["kind"] == "dir" else 0, r))
    changes = [{"op": "rm", "path": "/" + r} for r in removed]
    changes += [{"op": "mkdir", "path": "/" + r, "mode": _octal(new[r]["mode"])}
                for r in sorted(mkdirs, key=lambda r: (depth(r), r))]
    changes += [{"op": "write", "path": "/" + r, "content": _content(d), "mode": _octal(m)}
                for r, m, d in sorted(writes)]
    changes += [{"op": "chmod", "path": "/" + r, "mode": _octal(m)} for r, m in sorted(chmods)]
    return changes


def run_layerfs(argv):
    """Run layerfs and parse its last stdout line as JSON; stderr is shown, argv never."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True)
    except OSError as exc:
        raise NofuseError(f"cannot run layerfs: {exc.strerror}") from None
    if proc.returncode != 0:
        raise NofuseError(f"layerfs {' '.join(argv[1:3])} failed ({proc.returncode}): {proc.stderr.strip()}")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    try:
        return json.loads(lines[-1])
    except (IndexError, ValueError):
        raise NofuseError(f"layerfs {' '.join(argv[1:3])} gave no JSON") from None


def _caller(args):
    return ["--caller", args.caller] if args.caller else []


def _head(args, project, branch):
    return run_layerfs([args.layerfs, "branch", "get", project, branch, "--json", *_caller(args)]).get("commit")


def save_meta(root, meta):
    fd, tmp = tempfile.mkstemp(dir=root, prefix=".layerfs-nofuse.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(meta, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, os.path.join(root, META))
    except BaseException:
        os.unlink(tmp)
        raise


def load_meta(root):
    path = os.path.join(root, META)
    if os.path.islink(path):
        raise NofuseError("metadata is a symlink")
    try:
        with open(path) as f:
            meta = json.load(f)
    except (OSError, ValueError) as exc:
        raise NofuseError(f"cannot read {META}: {exc}") from None
    if meta.get("version") != VERSION or not all(k in meta for k in ("project", "branch", "base", "entries")):
        raise NofuseError(f"unsupported {META}")
    for rel in meta["entries"]:
        check_rel(rel)
    return meta


def checkout(args):
    root = os.path.abspath(args.directory)
    out = run_layerfs([args.layerfs, "project", "export", args.project, root,
                       "--branch", args.branch, "--json", "--detail", *_caller(args)])
    base = out.get("commit") or _head(args, args.project, args.branch)
    save_meta(root, {"version": VERSION, "project": args.project, "branch": args.branch,
                     "base": base, "entries": scan(root)})
    return {"status": "checked-out", "commit": base}


def commit(args):
    root = os.path.abspath(args.directory)
    meta = load_meta(root)
    new = scan(root)

    def read(rel):
        fd = os.open(os.path.join(root, rel), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            return f.read()

    changes = build_changes(meta["entries"], new, read)
    if not changes:
        return {"status": "unchanged", "commit": meta["base"]}
    fd, plan = tempfile.mkstemp(prefix="layerfs-nofuse-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(changes, f)
        out = run_layerfs([args.layerfs, "file", "apply", meta["project"], meta["branch"],
                           "--expected", meta["base"], "--from", plan, "--json",
                           *_caller(args), "-m", args.message])
    finally:
        os.unlink(plan)
    base = out.get("commit") or _head(args, meta["project"], meta["branch"])
    save_meta(root, {**meta, "base": base, "entries": new})
    return {"status": "committed", "commit": base, "changes": len(changes)}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--layerfs", default=shutil.which("layerfs") or "layerfs")
    p.add_argument("--caller")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("checkout")
    c.add_argument("project")
    c.add_argument("branch")
    c.add_argument("directory")
    m = sub.add_parser("commit")
    m.add_argument("directory")
    m.add_argument("-m", "--message", default="layerfs-nofuse commit")
    args = p.parse_args(argv)
    try:
        result = (checkout if args.cmd == "checkout" else commit)(args)
    except NofuseError as exc:
        print(f"layerfs_nofuse: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
