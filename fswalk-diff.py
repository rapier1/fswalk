#!/usr/bin/env python3
"""fswalk_diff - list entries that are new or changed between two fswalk manifests.

Standard library only, Python 3.6+.

    fswalk_diff.py OLD.manifest NEW.manifest > changed.paths

By default an entry is reported when it is in NEW and either has no entry in
OLD (added) or its type, size or mtime differ (modified). atime, nlink,
blocks, dev, ino, uid, gid and mode are ignored on purpose: reading a file
moves its atime, so comparing whole records would flag everything a transfer
has touched.

    --added-only    report only paths that are absent from OLD
    --removed       report paths in OLD that are absent from NEW

Memory: one 16-byte fingerprint per entry of the first manifest read, held in
a set. Expect very roughly 100-150 bytes per entry.
"""

import argparse
import hashlib
import sys

REC_SEP = b"\0"
FLD_SEP = b"\t"
NFIELDS = 12


def records(path, counts):
    """Yield (type, size, mtime, path) as raw bytes for each stat record."""
    fh = sys.stdin.buffer if path == "-" else open(path, "rb")
    try:
        pending = b""
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            pending += chunk
            parts = pending.split(REC_SEP)
            pending = parts.pop()
            for rec in parts:
                if not rec or rec[:2] == b"x\t":     # blank, or xattr record
                    continue
                f = rec.split(FLD_SEP, NFIELDS - 1)
                if len(f) == NFIELDS:
                    yield f[0], f[5], f[7], f[11]
                elif len(f) == NFIELDS - 1:          # v1 manifest: no atime
                    yield f[0], f[5], f[7], f[10]
                else:
                    counts["bad"] += 1
        if pending.strip():
            # No trailing NUL: the file stops mid-record, so the path may be
            # cut short. Never use it.
            counts["bad"] += 1
    finally:
        if fh is not sys.stdin.buffer:
            fh.close()


def fingerprint(typ, size, mtime, path, path_only):
    h = hashlib.blake2b(digest_size=16)
    if not path_only:
        h.update(typ + FLD_SEP + size + FLD_SEP + mtime + FLD_SEP)
    h.update(path)
    return h.digest()


def main():
    ap = argparse.ArgumentParser(
        description="List new or changed entries between two fswalk manifests.")
    ap.add_argument("old", help="earlier manifest")
    ap.add_argument("new", help="later manifest")
    ap.add_argument("-t", "--types", default="f",
                    help="record types to consider: any of f, d, l, o "
                         "(default: f)")
    ap.add_argument("--added-only", action="store_true",
                    help="report only paths absent from OLD")
    ap.add_argument("--removed", action="store_true",
                    help="report paths in OLD that are absent from NEW")
    ap.add_argument("--strip-prefix", default="",
                    help="remove this leading string from each path printed")
    ap.add_argument("-0", "--print0", action="store_true",
                    help="NUL-terminate output instead of newline")
    opts = ap.parse_args()

    if opts.added_only and opts.removed:
        ap.error("--added-only and --removed cannot be combined")

    types = set(t.encode() for t in opts.types)
    path_only = opts.added_only or opts.removed
    base, probe = (opts.new, opts.old) if opts.removed else (opts.old, opts.new)
    prefix = opts.strip_prefix.encode("utf-8", "surrogateescape")
    sep = REC_SEP if opts.print0 else b"\n"
    counts = {"bad": 0}

    seen = set()
    for typ, size, mtime, path in records(base, counts):
        if typ in types:
            seen.add(fingerprint(typ, size, mtime, path, path_only))

    out = sys.stdout.buffer
    nout = 0
    nnewline = 0
    for typ, size, mtime, path in records(probe, counts):
        if typ not in types:
            continue
        if fingerprint(typ, size, mtime, path, path_only) in seen:
            continue
        if prefix and path.startswith(prefix):
            path = path[len(prefix):]
        if b"\n" in path:
            nnewline += 1
        out.write(path + sep)
        nout += 1
    out.flush()

    what = ("removed" if opts.removed
            else "added" if opts.added_only else "added or modified")
    sys.stderr.write("%d %s entries\n" % (nout, what))
    if nnewline and not opts.print0:
        sys.stderr.write(
            "warning: %d paths contain a newline and are ambiguous in "
            "newline-delimited output; use -0\n" % nnewline)
    if counts["bad"]:
        sys.stderr.write(
            "warning: skipped %d malformed or truncated manifest records; "
            "results may be incomplete\n" % counts["bad"])
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.stderr.close()
        sys.exit(1)
