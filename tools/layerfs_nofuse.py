#!/usr/bin/env python3
"""Check a Branch out to an ordinary directory and commit it back, without FUSE.

For containers with no /dev/fuse or CAP_SYS_ADMIN. `checkout` runs
`layerfs project export`; `commit` diffs the directory against the manifest
saved at checkout and sends one `layerfs file apply --unchanged-since <base>`,
so only a path that someone else also changed is refused; `sync` brings other
people's commits into the directory file by file. Standard library only.

Limits (each a refusal, never a silent skip): regular files, directories and
symlinks only; `file apply` has no symlink operation, so a symlink can be
checked out, kept, removed or brought in by `sync`, but `commit` refuses to
create or retarget one; the manifest keeps no owner or link count.
"""
import argparse
import base64
import errno
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

META = ".layerfs-nofuse.json"
JOURNAL = ".layerfs-nofuse.journal.json"
VERSION = 2
SKIP_ROOT = (META, JOURNAL)
DEFAULT_EXCLUDE = (".git",)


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


def _skipped(rel, name, exclude):
    # a bare name matches at every level; a path with `/` matches that path only
    return name in exclude or rel in exclude


def scan(root, previous=None, exclude=DEFAULT_EXCLUDE):
    """The manifest of `root`: {relative path: entry}, via lstat, never following links.

    A regular file whose prior entry has the same size and mtime_ns keeps its
    hash (shortcut: racy within one mtime tick; the same trade as git's index).
    """
    if not stat.S_ISDIR(os.lstat(root).st_mode):
        raise NofuseError("directory is not a real directory")
    previous = previous or {}
    entries = {}

    def walk(abs_dir, rel_dir):
        for item in sorted(os.scandir(abs_dir), key=lambda e: e.name):
            rel = f"{rel_dir}/{item.name}" if rel_dir else item.name
            if not rel_dir and item.name in SKIP_ROOT:
                continue
            if _skipped(rel, item.name, exclude):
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
                prior = previous.get(rel)
                if (prior and prior.get("kind") == "file" and prior.get("size") == st.st_size
                        and prior.get("mtime_ns") == st.st_mtime_ns):
                    digest = prior["sha256"]
                else:
                    digest = _sha256(item.path)
                entries[rel] = {"kind": "file", "mode": mode, "sha256": digest,
                                "size": st.st_size, "mtime_ns": st.st_mtime_ns}
            else:
                raise NofuseError(f"special file not supported: {rel}")

    walk(root, "")
    return entries


def sig(entry):
    """What two entries must share to be the same: kind, mode and content or target."""
    if entry is None:
        return None
    if entry["kind"] == "symlink":
        return ("symlink", entry["target"])
    if entry["kind"] == "dir":
        return ("dir", entry["mode"])
    return ("file", entry["mode"], entry["sha256"])


def same_tree(a, b):
    return a.keys() == b.keys() and all(sig(a[k]) == sig(b[k]) for k in a)


def _octal(mode):
    return f"{mode:04o}"


def _content(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(data).decode("ascii")}


def iter_changes(old, new, read):
    """Yield the file.apply records taking manifest `old` to `new`, one at a time.

    `read(rel)` gives a file's bytes and is called only as its record is yielded.
    Refusals are raised before the first record.
    """
    removed, mkdirs, writes, chmods = [], [], [], []
    for rel, n in new.items():
        o = old.get(rel)
        if n["kind"] == "symlink":
            if o is None or o["kind"] != "symlink" or o["target"] != n["target"]:
                raise NofuseError(f"cannot create or change a symlink (file apply has no symlink operation): {rel}")
            continue
        if o is not None and o["kind"] != n["kind"]:
            removed.append(rel)
            o = None
        if n["kind"] == "dir":
            if o is None:
                mkdirs.append(rel)
            elif o["mode"] != n["mode"]:
                chmods.append(rel)
        elif o is None or o["sha256"] != n["sha256"]:
            writes.append(rel)
        elif o["mode"] != n["mode"]:
            chmods.append(rel)
    removed += [rel for rel in old if rel not in new]

    def depth(rel):
        return rel.count("/")

    # files and symlinks first, then directories deepest-first
    removed.sort(key=lambda r: (old[r]["kind"] == "dir", -depth(r) if old[r]["kind"] == "dir" else 0, r))

    def records():
        for r in removed:
            yield {"op": "rm", "path": "/" + r}
        for r in sorted(mkdirs, key=lambda r: (depth(r), r)):
            yield {"op": "mkdir", "path": "/" + r, "mode": _octal(new[r]["mode"])}
        for r in sorted(writes):
            data = read(r)
            if hashlib.sha256(data).hexdigest() != new[r]["sha256"]:
                raise NofuseError(f"file changed during commit: {r}")
            yield {"op": "write", "path": "/" + r, "content": _content(data), "mode": _octal(new[r]["mode"])}
        for r in sorted(chmods):
            yield {"op": "chmod", "path": "/" + r, "mode": _octal(new[r]["mode"])}

    return records()


def build_changes(old, new, read):
    """`iter_changes` as a list (tests only; `commit` streams)."""
    return list(iter_changes(old, new, read))


def write_plan(fh, changes):
    """Stream `changes` to `fh` as one JSON array; returns how many records."""
    fh.write("[")
    count = 0
    for change in changes:
        fh.write(("," if count else "") + json.dumps(change))
        count += 1
    fh.write("]")
    return count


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


def save_meta(root, meta, name=META):
    """Write `meta` to `root/name` atomically (temp file, fsync, rename)."""
    fd, tmp = tempfile.mkstemp(dir=root, prefix=".layerfs-nofuse.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(meta, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, os.path.join(root, name))
    except BaseException:
        os.unlink(tmp)
        raise


def _load_json(root, name):
    path = os.path.join(root, name)
    if os.path.islink(path):
        raise NofuseError(f"{name} is a symlink")
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError) as exc:
        raise NofuseError(f"cannot read {name}: {exc}") from None


def load_meta(root):
    meta = _load_json(root, META)
    if meta.get("version") != VERSION or not all(
            k in meta for k in ("project", "branch", "base", "entries", "exclude")):
        raise NofuseError(f"unsupported {META}")
    for rel in meta["entries"]:
        check_rel(rel)
    for rel in meta["exclude"]:
        check_rel(rel)
    return meta


def _journal_path(root):
    return os.path.join(root, JOURNAL)


def _clear_journal(root):
    try:
        os.unlink(_journal_path(root))
    except FileNotFoundError:
        pass


def _export(args, project, branch, dest):
    """Export the Branch head to `dest`; returns the exported Commit."""
    out = run_layerfs([args.layerfs, "project", "export", project, dest,
                       "--branch", branch, "--json", "--detail", *_caller(args)])
    return out.get("commit") or _head(args, project, branch)


def checkout(args):
    root = os.path.abspath(args.directory)
    exclude = list(DEFAULT_EXCLUDE)
    for rel in getattr(args, "exclude", None) or []:
        if check_rel(rel) not in exclude:
            exclude.append(rel)
    base = _export(args, args.project, args.branch, root)
    save_meta(root, {"version": VERSION, "project": args.project, "branch": args.branch,
                     "base": base, "exclude": exclude, "entries": scan(root, None, exclude)})
    return {"status": "checked-out", "commit": base}


def recover(args, root, meta):
    """Reconcile a journal left by a commit whose apply may have been published.

    Never re-sends file.apply: it only compares the Branch head's tree with
    this directory (or with what the dead commit meant to publish).
    """
    journal = _load_json(root, JOURNAL)
    with tempfile.TemporaryDirectory() as tmp:
        head = _export(args, meta["project"], meta["branch"], tmp)
        remote = scan(tmp, None, meta["exclude"])
    local = scan(root, meta["entries"], meta["exclude"])
    if same_tree(remote, local):
        entries = local
    elif same_tree(remote, journal["entries"]):
        entries = journal["entries"]  # published as intended; later local edits stay pending
    else:
        raise NofuseError(
            f"{JOURNAL} found and the Branch head differs from this directory, so an earlier "
            "commit may or may not have been published; run `sync`, then `commit`")
    save_meta(root, {**meta, "base": head, "entries": entries, "unseen": []})
    _clear_journal(root)
    return {"status": "recovered", "commit": head}


def _paths_between(args, project, old, new):
    """The paths whose content, kind or mode differs from Commit `old` to Commit `new`."""
    paths, cursor = [], None
    while True:
        out = run_layerfs([args.layerfs, "commit", "diff", project, new, "--from", old, "--limit", "1000",
                           *(["--cursor", cursor] if cursor else []), "--json", *_caller(args)])
        paths += [item["path"].lstrip("/") for item in out["items"] if item.get("change") != "mtime"]
        cursor = out.get("next_cursor")
        if not cursor:
            return paths


def _refuse_unseen(meta, new):
    """Refuse a change to a path that someone else changed and this directory has not taken in.

    The last commit moved `base` past those changes, so `--unchanged-since`
    alone would let this one overwrite them.
    """
    unseen = meta.get("unseen") or []
    if not unseen:
        return
    old = meta["entries"]
    changed = [rel for rel in set(old) | set(new) if sig(old.get(rel)) != sig(new.get(rel))]
    hit = sorted({u for u in unseen for c in changed
                  if u == c or u.startswith(c + "/") or c.startswith(u + "/")})
    if hit:
        raise NofuseError("someone else changed this too; run `sync` first: " + ", ".join(hit[:5]))


def commit(args):
    root = os.path.abspath(args.directory)
    meta = load_meta(root)
    if os.path.lexists(_journal_path(root)):
        return recover(args, root, meta)
    new = scan(root, meta["entries"], meta["exclude"])

    _refuse_unseen(meta, new)

    def read(rel):
        fd = os.open(os.path.join(root, rel), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            return f.read()

    changes = iter_changes(meta["entries"], new, read)
    fd, plan = tempfile.mkstemp(prefix="layerfs-nofuse-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            count = write_plan(f, changes)
        if not count:
            return {"status": "unchanged", "commit": meta["base"]}
        # written before the apply: if the apply lands and the save below does not, the next commit reconciles
        save_meta(root, {"old_base": meta["base"], "entries": new}, JOURNAL)
        # any failure keeps the journal: even a nonzero exit may have published, so `commit` reconciles or `sync` clears it
        out = run_layerfs([args.layerfs, "file", "apply", meta["project"], meta["branch"],
                           "--unchanged-since", meta["base"], "--from", plan, "--json", "--detail",
                           *_caller(args), "-m", args.message])
    finally:
        os.unlink(plan)
    base = out.get("commit") or _head(args, meta["project"], meta["branch"])
    unseen = set(meta.get("unseen") or [])
    if out.get("parent") and out["parent"] != meta["base"]:  # it landed on top of someone else's commits
        unseen.update(_paths_between(args, meta["project"], meta["base"], out["parent"]))
    save_meta(root, {**meta, "base": base, "entries": new, "unseen": sorted(unseen)})
    _clear_journal(root)
    return {"status": "committed", "commit": base, "changes": count}


class Obstructed(Exception):
    """A remote path cannot be placed because the directory holds something else there."""


def _real_parent(root, rel):
    cur = root
    for part in rel.split("/")[:-1]:
        cur = os.path.join(cur, part)
        try:
            if not stat.S_ISDIR(os.lstat(cur).st_mode):
                raise Obstructed(rel)
        except FileNotFoundError:
            raise Obstructed(rel) from None


def _remove(root, rel):
    """Remove a path the remote deleted; a directory that still holds local files stays."""
    _real_parent(root, rel)
    path = os.path.join(root, rel)
    try:
        if stat.S_ISDIR(os.lstat(path).st_mode):
            os.rmdir(path)
        else:
            os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
            raise Obstructed(rel) from None  # local files remain under it: a conflict, kept
        raise


def _place(root, src_root, rel, entry):
    """Make `root/rel` match remote `entry`, copied from `src_root`; never follows links."""
    _real_parent(root, rel)
    path = os.path.join(root, rel)
    try:
        cur = os.lstat(path)
    except FileNotFoundError:
        cur = None
    if cur is not None and stat.S_ISDIR(cur.st_mode) and entry["kind"] != "dir":
        try:
            os.rmdir(path)
        except OSError:
            raise Obstructed(rel) from None
        cur = None
    if entry["kind"] == "dir":
        if cur is not None and not stat.S_ISDIR(cur.st_mode):
            os.unlink(path)
            cur = None
        if cur is None:
            os.mkdir(path)
        os.chmod(path, entry["mode"])
    elif entry["kind"] == "symlink":
        if cur is not None:
            os.unlink(path)
        os.symlink(entry["target"], path)
    else:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".layerfs-nofuse.", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as out, open(os.path.join(src_root, rel), "rb") as src:
                shutil.copyfileobj(src, out)
            os.chmod(tmp, entry["mode"])
            os.replace(tmp, path)
        except BaseException:
            os.unlink(tmp)
            raise


def sync(args):
    """Bring remote-only changes into the directory; keep local-only; list same-path conflicts."""
    root = os.path.abspath(args.directory)
    meta = load_meta(root)
    exclude = meta["exclude"]
    base_entries = meta["entries"]
    local = scan(root, base_entries, exclude)
    with tempfile.TemporaryDirectory() as tmp:
        head = _export(args, meta["project"], meta["branch"], tmp)
        remote = scan(tmp, None, exclude)
        conflicts, take = [], []
        for rel in sorted(set(base_entries) | set(local) | set(remote)):
            b, l, r = base_entries.get(rel), local.get(rel), remote.get(rel)
            if sig(r) == sig(b) or sig(l) == sig(r):
                continue
            (take if sig(l) == sig(b) else conflicts).append(rel)
        done = set()
        for rel in sorted((r for r in take if r not in remote), reverse=True):
            try:
                _remove(root, rel)
            except Obstructed:
                conflicts.append(rel)
        for rel in (r for r in take if r in remote):
            try:
                _place(root, tmp, rel, remote[rel])
                done.add(rel)
            except Obstructed:
                conflicts.append(rel)
    entries = {}
    for rel, e in remote.items():
        entry = {k: v for k, v in e.items() if k not in ("size", "mtime_ns")}
        if e["kind"] == "file" and (rel in done or (rel in local and sig(local[rel]) == sig(e))):
            st = os.lstat(os.path.join(root, rel))
            entry.update(size=st.st_size, mtime_ns=st.st_mtime_ns)
        entries[rel] = entry
    save_meta(root, {**meta, "base": head, "entries": entries, "unseen": []})
    _clear_journal(root)  # the journal's base is superseded
    conflicts.sort()
    return {"status": "conflicts" if conflicts else "synced", "base": head, "conflicts": conflicts}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--layerfs", default=shutil.which("layerfs") or "layerfs")
    p.add_argument("--caller")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("checkout")
    c.add_argument("project")
    c.add_argument("branch")
    c.add_argument("directory")
    c.add_argument("--caller", default=argparse.SUPPRESS)
    c.add_argument("--exclude", action="append", default=[], metavar="REL",
                   help="relative path (or bare name at any level) to leave out; .git is always left out")
    m = sub.add_parser("commit")
    m.add_argument("directory")
    m.add_argument("--caller", default=argparse.SUPPRESS)
    m.add_argument("-m", "--message", default="layerfs-nofuse commit")
    y = sub.add_parser("sync")
    y.add_argument("directory")
    y.add_argument("--caller", default=argparse.SUPPRESS)
    args = p.parse_args(argv)
    try:
        result = {"checkout": checkout, "commit": commit, "sync": sync}[args.cmd](args)
    except NofuseError as exc:
        print(f"layerfs_nofuse: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 1 if result.get("conflicts") else 0  # conflicts: JSON is printed, exit 1 so scripts stop


if __name__ == "__main__":
    sys.exit(main())
