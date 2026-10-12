#!/usr/bin/env python3
#
# Copyright (c) 2026 The Board of Trustees of Carnegie Mellon University.
#
# Author: Chris Rapier <rapier@psc.edu>
#
# Licensed under the BSD 2-Clause License. See fswalk.py for the full text.

"""Verification tests for fswalk.

    python3 test_fswalk.py                  # run them
    python3 test_fswalk.py -v               # ... and name each one
    python3 test_fswalk.py DuTests          # one class
    FSWALK=/tmp/modified.py python3 test_fswalk.py

Two kinds of test live here. Integration tests drive the real command line
through a subprocess and read what it prints; unit tests import fswalk.py and
call into it directly, which is the only way to reach things like an
interrupted directory walk without racing a signal.

Where a number can be computed two ways it is. The du rollups are checked
against reference implementations at the bottom of this file that sum every
entry at or under a directory by brute force - no rollup, no ordering, no
shared work. They are far too slow to ship, which is the point: they are
simple enough to read and agree with, so a disagreement means the fast path in
fswalk.py is what needs explaining. The mode parser is checked the same way,
against GNU chmod itself.

Stdlib only. Nothing outside a temporary directory is touched. Tests needing
root, extended attributes, or a chmod binary skip themselves when those are
not available, so a clean run on a restricted host is expected rather than
suspicious.
"""

import errno
import importlib.util
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
# Overridable so the suite can be pointed at a modified copy, which is how you
# check that these tests would actually catch a regression.
FSWALK = os.environ.get("FSWALK", os.path.join(HERE, "fswalk.py"))

_spec = importlib.util.spec_from_file_location("fswalk_under_test", FSWALK)
fsw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fsw)


# --------------------------------------------------------------------------
# harness
# --------------------------------------------------------------------------


def run(*args, **kw):
    """Run fswalk. Returns (returncode, stdout bytes, stderr bytes).

    env, if given, is added to the inherited environment rather than
    replacing it.
    """
    env = dict(os.environ, **kw["env"]) if kw.get("env") else None
    p = subprocess.Popen([sys.executable, FSWALK] + [str(a) for a in args],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         stdin=kw.get("stdin"), env=env)
    out, err = p.communicate(kw.get("input"))
    return p.returncode, out, err


def rows(out, nfields):
    """Split tabular output into field lists. Path is last, so bound it."""
    return [line.split(b"\t", nfields - 1)
            for line in out.split(b"\n") if line]


def records(blob):
    """(typ, uid, blocks, size, nlink, dev, ino, path) for each file record."""
    out = []
    for rec in blob.split(b"\0"):
        if not rec or rec[:2] == b"x\t":
            continue
        f = rec.split(b"\t", 11)
        if len(f) != 12:
            continue
        out.append((f[0], int(f[1]), int(f[6]), int(f[5]),
                    int(f[4]), int(f[9]), int(f[10]), f[11]))
    return out


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def paths_in(blob):
    return set(r[7] for r in records(blob))


def have_xattrs(where):
    probe = os.path.join(where, ".xattr-probe")
    try:
        open(probe, "w").close()
        os.setxattr(probe, "user.probe", b"1")
        return True
    except OSError:
        return False
    finally:
        try:
            os.unlink(probe)
        except OSError:
            pass


# Names that have to survive every subcommand byte for byte: invalid UTF-8,
# valid UTF-8 outside ASCII, carriage returns in the middle, at the end, and
# ahead of a newline, backslashes that nothing may unescape, and names that
# are all or partly spaces that nothing may trim.
ODD_NAMES = (
    b"bad\xff\xfeutf8",
    b"r\xc3\xa9sum\xc3\xa9",        # resume with acute accents
    b"\xe6\x96\x87\xe4\xbb\xb6",    # CJK, three bytes a character
    b"cr\rmid",
    b"trail\r",
    b"crlf\r\nname",
    b"\\",
    b"\\\\",
    b" ",
    b"  ",
    b" lead",
    b"trail ",
)

# stdout that refuses anything it cannot encode. utf-8:strict is an ordinary
# UTF-8 locale on Python 3.7+; ascii:strict is Python 3.6 under the C locale,
# where even valid UTF-8 names do not encode.
STRICT_STDOUT = ("utf-8:strict", "ascii:strict")


def build_tree(base):
    """A tree with the awkward cases in it: nesting, an empty directory, a
    hardlink, a symlink, a symlink to a directory, and a non-UTF-8 name."""
    os.makedirs(os.path.join(base, "a", "b", "c"))
    os.makedirs(os.path.join(base, "empty"))
    for rel, size in (("a/f1", 3000), ("a/b/f2", 100),
                      ("a/b/c/f3", 7000), ("a/f4", 50)):
        with open(os.path.join(base, rel), "wb") as fh:
            fh.write(b"x" * size)
    os.link(os.path.join(base, "a/f1"), os.path.join(base, "a/b/hard"))
    os.symlink("f1", os.path.join(base, "a/sym"))
    os.symlink(os.path.join(base, "a", "b"), os.path.join(base, "a/dirlink"))
    with open(os.path.join(os.fsencode(base), b"a/odd\xff\xfename"), "wb") as fh:
        fh.write(b"z" * 10)
    os.chmod(os.path.join(base, "a/f1"), 0o640)
    os.chmod(os.path.join(base, "a", "b"), 0o750)
    return base


# --------------------------------------------------------------------------
# reference implementations, deliberately naive
# --------------------------------------------------------------------------


def naive_du(recs, count_links=False):
    """(alloc, apparent, subtree_files, own_files) per directory, longhand."""
    alldirs = set(p for t, u, b, s, n, dv, i, p in recs if t == b"d")
    seen = set()
    entries = []
    for typ, uid, blocks, size, nlink, dev, ino, path in recs:
        if typ == b"d":
            entries.append((path, uid, blocks, 0, 0))
            continue
        if not count_links and nlink > 1:
            if (dev, ino) in seen:
                continue
            seen.add((dev, ino))
        entries.append((os.path.dirname(path), uid, blocks, size, 1))
    table = {}
    for d in alldirs:
        alloc = app = files = own = 0
        for container, uid, blocks, size, isfile in entries:
            under = container == d or container.startswith(d + b"/")
            if under:
                alloc += blocks
                app += size
                files += isfile
            if container == d:
                own += isfile
        table[d] = (alloc, app, files, own)
    return alldirs, table


def naive_by_user(recs, count_links=False):
    """{(uid, dir): (alloc, apparent, files)}, same brute force per user."""
    alldirs = set(p for t, u, b, s, n, dv, i, p in recs if t == b"d")
    seen = set()
    entries = []
    for typ, uid, blocks, size, nlink, dev, ino, path in recs:
        if typ == b"d":
            entries.append((uid, path, blocks, 0, 0))
            continue
        if not count_links and nlink > 1:
            if (dev, ino) in seen:
                continue
            seen.add((dev, ino))
        entries.append((uid, os.path.dirname(path), blocks, size, 1))
    users = sorted(set(u for u, _, _, _, _ in entries))
    table = {}
    for uid in users:
        for d in alldirs:
            alloc = app = files = 0
            for u2, container, blocks, size, isfile in entries:
                if u2 != uid:
                    continue
                if container == d or container.startswith(d + b"/"):
                    alloc += blocks
                    app += size
                    files += isfile
            table[(uid, d)] = (alloc, app, files)
    return alldirs, users, table


def synth_owners(path, uids, dir_owner):
    """Rewrite the uid column so one manifest has several owners in it.

    chown needs root and these tests must not, so ownership is synthesised
    instead. Hardlinks share an inode and therefore an owner - uid belongs to
    the inode, not the name - so assignment is per inode, not per record.
    Directories all go to dir_owner, which leaves the other users owning only
    files underneath directories somebody else owns: the case the rollup has
    to carry across.
    """
    out, i, by_inode = [], 0, {}
    for rec in read(path).split(b"\0"):
        if not rec:
            continue
        if rec[:2] == b"x\t":
            out.append(rec)
            continue
        f = rec.split(b"\t", 11)
        if f[0] == b"d":
            f[1] = b"%d" % dir_owner
        else:
            key = (f[9], f[10])
            if key not in by_inode:
                by_inode[key] = uids[i % len(uids)]
                i += 1
            f[1] = b"%d" % by_inode[key]
        out.append(b"\t".join(f))
    with open(path, "wb") as fh:
        fh.write(b"".join(r + b"\0" for r in out))


class TmpTree(unittest.TestCase):
    """Base: a tree and a manifest of it, torn down afterwards."""

    xattrs = False

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="fswalk-test-")
        cls.tree = build_tree(os.path.join(cls.tmp, "tree"))
        cls.root = os.fsencode(cls.tree)
        cls.mf = os.path.join(cls.tmp, "m.mf")
        args = ["scan", cls.tree, "-o", cls.mf, "-q"]
        if cls.xattrs:
            args.append("--xattrs")
        rc, _, err = run(*args)
        assert rc == 0, err
        cls.recs = records(read(cls.mf))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def tmpfile(self, name):
        return os.path.join(self.tmp, name)


# --------------------------------------------------------------------------
# unit tests: the parts that are awkward to reach through the command line
# --------------------------------------------------------------------------


class ModeSpecTests(unittest.TestCase):

    def apply(self, spec, start, is_dir):
        return fsw.ModeSpec(spec).apply(start, is_dir)

    def test_octal_is_taken_literally(self):
        self.assertEqual(self.apply("0644", 0o777, False), 0o644)
        self.assertEqual(self.apply("2755", 0o600, True), 0o2755)

    def test_capital_x_is_directories_and_already_executable_files(self):
        self.assertEqual(self.apply("a+rX", 0o600, True) & 0o111, 0o111)
        self.assertEqual(self.apply("a+rX", 0o600, False) & 0o111, 0)
        self.assertEqual(self.apply("a+rX", 0o700, False) & 0o111, 0o111)

    def test_equals_leaves_setgid_on_directories_unless_s_named(self):
        self.assertEqual(self.apply("a=rx", 0o2755, True) & 0o6000, 0o2000)
        self.assertEqual(self.apply("a=rxs", 0o2755, True) & 0o6000, 0o6000)
        self.assertEqual(self.apply("a=rx", 0o2755, False) & 0o6000, 0)

    def test_sticky_belongs_to_other(self):
        """chmod u+t and g+t are no-ops; only o, a or a bare who set it."""
        self.assertEqual(self.apply("u+t", 0o755, True) & 0o1000, 0)
        self.assertEqual(self.apply("g+t", 0o755, True) & 0o1000, 0)
        self.assertEqual(self.apply("ug+t", 0o755, True) & 0o1000, 0)
        self.assertEqual(self.apply("o+t", 0o755, True) & 0o1000, 0o1000)
        self.assertEqual(self.apply("a+t", 0o755, True) & 0o1000, 0o1000)
        self.assertEqual(self.apply("u-t", 0o1755, True) & 0o1000, 0o1000)
        self.assertEqual(self.apply("a-t", 0o1755, True) & 0o1000, 0)

    def test_setuid_and_setgid_follow_their_who(self):
        self.assertEqual(self.apply("u+s", 0o755, False) & 0o6000, 0o4000)
        self.assertEqual(self.apply("g+s", 0o755, False) & 0o6000, 0o2000)
        self.assertEqual(self.apply("o+s", 0o755, False) & 0o6000, 0)
        self.assertEqual(self.apply("a+s", 0o755, False) & 0o6000, 0o6000)

    def test_copy_form(self):
        self.assertEqual(self.apply("g=u", 0o750, False) & 0o070, 0o070)

    def test_omitted_who_is_rejected(self):
        for spec in ("+w", "-x", "=rwx", "+rwx"):
            with self.assertRaises(ValueError) as cm:
                fsw.ModeSpec(spec)
            self.assertIn("explicit u, g, o or a", str(cm.exception))

    def test_bad_specs_are_rejected(self):
        for spec in ("", "qqq", "u+z", "0999", "a", "u", "+", "8"):
            with self.assertRaises(ValueError):
                fsw.ModeSpec(spec)

    def test_empty_perm_list_behaves_like_chmod(self):
        """chmod accepts u+ and u- as no-ops and u= as a clear."""
        self.assertEqual(self.apply("u+", 0o755, False), 0o755)
        self.assertEqual(self.apply("u-", 0o755, False), 0o755)
        self.assertEqual(self.apply("u=", 0o755, False), 0o055)

    def test_umask_spec_clears_bits(self):
        self.assertEqual(fsw.UmaskSpec("027").apply(0o777, True), 0o750)
        self.assertEqual(fsw.UmaskSpec("111").apply(0o755, True), 0o644)
        with self.assertRaises(ValueError):
            fsw.UmaskSpec("g+w")

    def test_strips_traversal_detects_the_dangerous_specs(self):
        for spec in ("a-x", "a=rw", "ugo-x"):
            self.assertTrue(fsw._strips_traversal(fsw.ModeSpec(spec)), spec)
        for spec in ("go-rwx", "a+rX", "g+w", "u=rwx,go=rx"):
            self.assertFalse(fsw._strips_traversal(fsw.ModeSpec(spec)), spec)
        self.assertTrue(fsw._strips_traversal(fsw.UmaskSpec("111")))
        self.assertFalse(fsw._strips_traversal(fsw.UmaskSpec("027")))


@unittest.skipUnless(shutil.which("chmod"), "no chmod binary")
class ChmodDifferentialTests(unittest.TestCase):
    """Compare the mode parser against GNU chmod on the same inputs.

    A curated set rather than an exhaustive sweep, so the suite stays quick;
    the cases here are the ones where the POSIX rules actually bite.
    """

    SPECS = ["u+r", "g+w", "o+x", "a+r", "ug+rw", "go-rwx", "a-x", "u-w",
             "a+X", "a+rX", "u+X", "go+X", "u=rwx", "g=rx", "o=", "a=rw",
             "a=rwx", "u+s", "g+s", "a+s", "o+t", "a+t", "u+t", "g+t",
             "ug+t", "a-t", "g=u", "o=u", "u=g", "u+rwx,go=rx", "g+w,o-rwx",
             "a+rX,go-w", "u+s,g+s", "ugo=r", "a=", "u+rwxs", "go=x"]
    STARTS = [0o000, 0o644, 0o755, 0o600, 0o777, 0o111,
              0o2775, 0o4711, 0o1777, 0o7777, 0o640, 0o750]

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="fswalk-chmod-")
        cls.f = os.path.join(cls.tmp, "f")
        cls.d = os.path.join(cls.tmp, "d")
        open(cls.f, "w").close()
        os.mkdir(cls.d)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_matches_gnu_chmod(self):
        checked = 0
        for target, is_dir in ((self.f, False), (self.d, True)):
            for start in self.STARTS:
                for spec in self.SPECS:
                    try:
                        parsed = fsw.ModeSpec(spec)
                    except ValueError:
                        continue
                    os.chmod(target, start)
                    p = subprocess.Popen(["chmod", spec, target],
                                         stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE)
                    p.communicate()
                    if p.returncode != 0:
                        continue
                    real = stat.S_IMODE(os.stat(target).st_mode)
                    mine = parsed.apply(start, is_dir)
                    checked += 1
                    self.assertEqual(
                        mine, real,
                        "%s on %s start %04o: chmod %04o, fswalk %04o"
                        % (spec, "dir" if is_dir else "file", start, real, mine))
        self.assertGreater(checked, 500, "too few comparisons to mean much")


class ManifestParsingTests(unittest.TestCase):

    def rec(self, *fields):
        return b"\t".join(fields)

    def test_current_record_parses(self):
        r = fsw._parse(self.rec(b"f", b"1", b"2", b"644", b"1", b"10", b"4096",
                                b"11", b"12", b"66", b"77", b"/x/y"))
        self.assertEqual((r.typ, r.uid, r.gid, r.mode, r.size, r.path),
                         (b"f", 1, 2, 0o644, 10, b"/x/y"))

    def test_v1_record_without_atime_parses(self):
        r = fsw._parse(self.rec(b"f", b"1", b"2", b"644", b"1", b"10", b"4096",
                                b"11", b"66", b"77", b"/x/y"))
        self.assertEqual(r.atime, 0)
        self.assertEqual((r.dev, r.ino, r.path), (66, 77, b"/x/y"))

    def test_path_may_contain_tabs_and_newlines(self):
        odd = b"/x/we\tird\nname"
        r = fsw._parse(self.rec(b"f", b"1", b"2", b"644", b"1", b"10", b"4096",
                                b"11", b"12", b"66", b"77", odd))
        self.assertEqual(r.path, odd)

    def test_path_may_contain_carriage_returns_and_non_ascii(self):
        for odd in ODD_NAMES:
            path = b"/x/" + odd + b"/" + odd
            r = fsw._parse(self.rec(b"f", b"1", b"2", b"644", b"1", b"10",
                                    b"4096", b"11", b"12", b"66", b"77", path))
            self.assertEqual(r.path, path)

    def test_malformed_records_are_rejected(self):
        self.assertIsNone(fsw._parse(b"f\t1\t2"))
        self.assertIsNone(fsw._parse(self.rec(
            b"f", b"1", b"2", b"NOTOCTAL", b"1", b"10", b"4096",
            b"11", b"12", b"66", b"77", b"/x")))

    def test_xattr_record_parses_and_round_trips(self):
        import base64
        r = fsw._parse(b"x\t" + base64.b64encode(b"user.n") + b"\t"
                       + base64.b64encode(b"\x00\xffval") + b"\t/x/y")
        self.assertEqual((r.name, r.value, r.path),
                         (b"user.n", b"\x00\xffval", b"/x/y"))

    def test_typechar(self):
        self.assertEqual(fsw._typechar(stat.S_IFREG | 0o644), b"f")
        self.assertEqual(fsw._typechar(stat.S_IFDIR | 0o755), b"d")
        self.assertEqual(fsw._typechar(stat.S_IFLNK | 0o777), b"l")
        self.assertEqual(fsw._typechar(stat.S_IFIFO | 0o644), b"o")

    def test_acl_decoding(self):
        import struct
        blob = struct.pack("<I", 2)
        for tag, perm, eid in ((0x01, 6, 0xFFFFFFFF), (0x02, 5, 1001),
                               (0x04, 4, 0xFFFFFFFF), (0x10, 7, 0xFFFFFFFF),
                               (0x20, 4, 0xFFFFFFFF)):
            blob += struct.pack("<HHI", tag, perm, eid)
        self.assertEqual(fsw.decode_acl(blob),
                         "user::rw-,user:1001:r-x,group::r--,mask::rwx,other::r--")

    def test_acl_decoder_rejects_rubbish(self):
        self.assertIsNone(fsw.decode_acl(b"\x01\x02"))
        self.assertIsNone(fsw.decode_acl(b"\x09\x00\x00\x00"))

    def test_human_sizes(self):
        self.assertEqual(fsw.human(0), "0B")
        self.assertEqual(fsw.human(1023), "1023B")
        self.assertEqual(fsw.human(1024), "1.0K")
        self.assertEqual(fsw.human(1024 ** 4), "1.0T")

    def test_owner_spec_parsing(self):
        me = pwd.getpwuid(os.getuid())
        self.assertEqual(fsw.parse_owner(str(me.pw_uid))[0], me.pw_uid)
        self.assertEqual(fsw.parse_owner("%d:%d" % (1, 2)), (1, 2))
        self.assertEqual(fsw.parse_owner(":%d" % 2), (None, 2))
        self.assertEqual(fsw.parse_owner(me.pw_name + ":")[1], me.pw_gid)
        for bad in ("", ":", "nosuchuser-xyzzy"):
            with self.assertRaises(ValueError):
                fsw.parse_owner(bad)

    def test_remap(self):
        self.assertEqual(fsw._remap(b"/a/b", b"/a", b"/z"), b"/z/b")
        self.assertEqual(fsw._remap(b"/a", b"/a", b"/z"), b"/z")
        self.assertIsNone(fsw._remap(b"/other", b"/a", b"/z"))
        self.assertEqual(fsw._remap(b"/a/b", None, None), b"/a/b")


# --------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------


class ScanTests(TmpTree):

    def test_every_entry_is_recorded(self):
        on_disk = set()
        for dirpath, dirnames, filenames in os.walk(os.fsencode(self.tree)):
            on_disk.add(dirpath)
            for n in dirnames + filenames:
                on_disk.add(os.path.join(dirpath, n))
        self.assertEqual(paths_in(read(self.mf)), on_disk)

    def test_types_and_modes_match_the_filesystem(self):
        for typ, uid, blocks, size, nlink, dev, ino, path in self.recs:
            st = os.lstat(path)
            self.assertEqual(typ, fsw._typechar(st.st_mode), path)
            self.assertEqual(size, st.st_size, path)
            self.assertEqual(blocks, st.st_blocks * 512, path)
            self.assertEqual(ino, st.st_ino, path)

    def test_non_utf8_names_round_trip(self):
        odd = os.path.join(self.root, b"a/odd\xff\xfename")
        self.assertIn(odd, paths_in(read(self.mf)))

    def test_symlink_to_directory_is_not_descended(self):
        link = os.path.join(self.root, b"a/dirlink")
        got = [r for r in self.recs if r[7] == link]
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][0], b"l")
        self.assertFalse([p for p in paths_in(read(self.mf))
                          if p.startswith(link + b"/")])

    def test_hardlinks_share_dev_and_ino(self):
        f1 = [r for r in self.recs if r[7].endswith(b"/a/f1")][0]
        hard = [r for r in self.recs if r[7].endswith(b"/a/b/hard")][0]
        self.assertEqual((f1[5], f1[6]), (hard[5], hard[6]))
        self.assertGreater(f1[4], 1)

    def test_output_to_stdout(self):
        rc, out, err = run("scan", self.tree, "-o", "-", "-q")
        self.assertEqual(rc, 0, err)
        self.assertEqual(paths_in(out), paths_in(read(self.mf)))

    def test_exclude_records_the_boundary_but_not_the_contents(self):
        out = self.tmpfile("ex.mf")
        rc, _, err = run("scan", self.tree, "-o", out, "-q", "-x", "/a/b")
        self.assertEqual(rc, 0, err)
        got = paths_in(read(out))
        boundary = os.path.join(self.root, b"a/b")
        self.assertIn(boundary, got)
        self.assertFalse([p for p in got if p.startswith(boundary + b"/")])

    def test_unstattable_root_is_an_error(self):
        rc, _, err = run("scan", self.tmpfile("nope"),
                         "-o", self.tmpfile("z.mf"), "-q")
        self.assertEqual(rc, 1)
        self.assertIn(b"cannot stat", err)
        self.assertIn(b"no readable roots", err)

    def test_one_bad_root_does_not_stop_the_others(self):
        out = self.tmpfile("mixed.mf")
        rc, _, err = run("scan", self.tmpfile("nope"), self.tree,
                         "-o", out, "-q")
        self.assertEqual(rc, 0)
        self.assertEqual(paths_in(read(out)), paths_in(read(self.mf)))
        rc, _, _ = run("scan", self.tmpfile("nope"), self.tree,
                       "-o", out, "-q", "--strict")
        self.assertEqual(rc, 1, "a bad root should count under --strict")

    def test_jobs_must_be_at_least_one(self):
        for bad in ("0", "-3", "abc"):
            rc, _, err = run("scan", self.tree, "-o", self.tmpfile("z.mf"),
                             "-q", "-j", bad)
            self.assertEqual(rc, 2, bad)
            self.assertIn(b"--jobs", err)

    def test_jobs_variations_agree(self):
        for j in (1, 2, 8):
            out = self.tmpfile("j%d.mf" % j)
            rc, _, err = run("scan", self.tree, "-o", out, "-q", "-j", j)
            self.assertEqual(rc, 0, err)
            self.assertEqual(paths_in(read(out)), paths_in(read(self.mf)))

    def test_unreadable_directory_is_reported_and_the_walk_continues(self):
        base = self.tmpfile("perm")
        os.makedirs(os.path.join(base, "locked", "under"), exist_ok=True)
        with open(os.path.join(base, "visible"), "w") as fh:
            fh.write("x")
        os.chmod(os.path.join(base, "locked"), 0o000)
        try:
            errf = self.tmpfile("perm.err")
            out = self.tmpfile("perm.mf")
            rc, _, err = run("scan", base, "-o", out, "-q", "--error-file", errf)
            self.assertEqual(rc, 0)
            self.assertIn(b"opendir", read(errf))
            self.assertIn(os.path.join(os.fsencode(base), b"visible"),
                          paths_in(read(out)))
            rc, out2, _ = run("errors", errf)
            self.assertEqual(rc, 0)
            self.assertIn(b"opendir", out2)
            rc, _, _ = run("scan", base, "-o", out, "-q",
                           "--error-file", errf, "--strict")
            self.assertEqual(rc, 1)
        finally:
            os.chmod(os.path.join(base, "locked"), 0o755)

    def test_errors_subcommand_on_a_missing_file(self):
        rc, out, _ = run("errors", self.tmpfile("nosuch.err"))
        self.assertEqual(rc, 0)
        self.assertIn(b"no error file", out)


class ScannerUnitTests(unittest.TestCase):
    """Reach the interrupt path directly rather than racing a signal."""

    class FakeWriter(object):
        def __init__(self):
            self.items = []

        def put(self, recs, done, errs):
            self.items.append((recs, done, errs))

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fswalk-scanner-")
        os.makedirs(os.path.join(self.tmp, "d", "sub"))
        for n in ("f1", "f2"):
            with open(os.path.join(self.tmp, "d", n), "w") as fh:
                fh.write("x")
        self.dpath = os.fsencode(os.path.join(self.tmp, "d"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scanner(self, skip=(), **kw):
        import argparse
        opts = argparse.Namespace(xdev=kw.get("xdev", False), xattrs=False,
                                  exclude_b=kw.get("exclude_b", []))
        w = self.FakeWriter()
        sc = fsw.Scanner(opts, w, set(skip))
        return sc, w

    def test_interrupted_directory_is_not_marked_done(self):
        """A short read must not reach the done file, or --resume skips it
        for good and both its remaining entries and every subdirectory below
        it are lost."""
        sc, w = self.scanner()
        sc.stop = True
        sc.process(self.dpath, None)
        recs, done, _ = w.items[0]
        self.assertIsNone(done)
        self.assertEqual(recs, b"")

    def test_completed_directory_is_marked_done(self):
        sc, w = self.scanner()
        sc.process(self.dpath, None)
        recs, done, _ = w.items[0]
        self.assertEqual(done, self.dpath)
        self.assertEqual(recs.count(b"\0"), 3)   # f1, f2, sub

    def test_already_done_directory_emits_nothing_and_is_not_remarked(self):
        sc, w = self.scanner(skip=[self.dpath])
        submitted = []
        sc.submit = lambda p, x: submitted.append(p)
        sc.process(self.dpath, None)
        recs, done, _ = w.items[0]
        self.assertEqual(recs, b"")
        self.assertIsNone(done, "a skipped directory should not be re-marked")
        self.assertEqual(submitted, [os.path.join(self.dpath, b"sub")],
                         "it still has to be descended to reach its children")

    def test_xdev_boundary_is_recorded_but_not_descended(self):
        sc, w = self.scanner(xdev=True)
        submitted = []
        sc.submit = lambda p, x: submitted.append(p)
        real_dev = os.stat(self.tmp).st_dev
        sc.process(self.dpath, real_dev + 999)
        recs, done, _ = w.items[0]
        self.assertEqual(submitted, [], "must not cross the boundary")
        self.assertIn(os.path.join(self.dpath, b"sub"), recs,
                      "the boundary directory itself should still be recorded")

    def test_manifest_is_flushed_before_the_done_record(self):
        """A directory is only admitted to be finished once its records have
        reached the operating system. The done file may then lag the manifest
        after a crash, costing a rescan, but it can never lead it, which would
        cost the records themselves. Checked on disk mid-flight, since close()
        would flush both and hide the ordering."""
        mpath = os.path.join(self.tmp, "w.mf")
        w = fsw.Writer(open(mpath, "wb"),
                       open(os.path.join(self.tmp, "w.done"), "wb"),
                       open(os.path.join(self.tmp, "w.err"), "wb"))
        try:
            w.put(b"a-record-far-smaller-than-one-buffer\0", b"/some/dir", [])
            w.q.join()
            self.assertGreater(
                os.path.getsize(mpath), 0,
                "records were still buffered when the directory was marked done")
        finally:
            w.close()

    def test_excluded_directory_is_recorded_but_not_descended(self):
        sc, w = self.scanner(exclude_b=[b"sub"])
        submitted = []
        sc.submit = lambda p, x: submitted.append(p)
        sc.process(self.dpath, None)
        recs, done, _ = w.items[0]
        self.assertEqual(submitted, [])
        self.assertIn(os.path.join(self.dpath, b"sub"), recs)


# --------------------------------------------------------------------------
# resume
# --------------------------------------------------------------------------


class ResumeTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fswalk-resume-")
        self.tree = os.path.join(self.tmp, "tree")
        # Wide enough that an interrupt lands mid-walk rather than after it.
        for i in range(12):
            for j in range(12):
                d = os.path.join(self.tree, "d%02d" % i, "s%02d" % j)
                os.makedirs(d)
                for k in range(3):
                    with open(os.path.join(d, "f%d" % k), "wb") as fh:
                        fh.write(b"x" * (k * 64))
        self.mf = os.path.join(self.tmp, "m.mf")
        self.done = os.path.join(self.tmp, "m.done")
        self.fresh = os.path.join(self.tmp, "fresh.mf")
        rc, _, err = run("scan", self.tree, "-o", self.fresh, "-q")
        assert rc == 0, err

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self, *extra):
        return run("scan", self.tree, "-o", self.mf,
                   "--done-file", self.done, "-q", *extra)

    def test_resume_requires_a_done_file(self):
        rc, _, err = run("scan", self.tree, "-o", self.mf, "-q", "--resume")
        self.assertEqual(rc, 2)
        self.assertIn(b"--resume needs --done-file", err)

    def test_done_file_carries_a_version_marker_and_offsets(self):
        self.scan()
        chunks = [c for c in read(self.done).split(b"\0") if c]
        self.assertEqual(chunks[0], fsw.DONE_MAGIC)
        ndirs = sum(1 for r in records(read(self.mf)) if r[0] == b"d")
        self.assertEqual(len(chunks) - 1, ndirs,
                         "every directory marked exactly once")
        for c in chunks[1:]:
            off, _, path = c.partition(b"\t")
            self.assertTrue(off.isdigit(), c)
            self.assertTrue(path.startswith(os.fsencode(self.tree)), c)

    def test_resume_after_a_complete_scan_changes_nothing(self):
        self.scan()
        before = read(self.mf)
        rc, _, err = self.scan("--resume")
        self.assertEqual(rc, 0, err)
        self.assertEqual(read(self.mf), before)

    def test_resume_trims_the_tail_of_an_interrupted_run(self):
        """Simulate a crash where the done file lagged the manifest.

        Without the trim those directories are walked again and their records
        appended a second time, which silently doubles du's numbers.
        """
        self.scan()
        chunks = [c for c in read(self.done).split(b"\0") if c]
        with open(self.done, "wb") as fh:
            fh.write(b"".join(c + b"\0" for c in chunks[:-4]))
        rc, _, err = self.scan("--resume")
        self.assertEqual(rc, 0, err)
        self.assertIn(b"trimmed", err)
        self.assertEqual(sorted(records(read(self.mf))),
                         sorted(records(read(self.fresh))))

    def test_done_file_ahead_of_the_manifest_is_reported(self):
        self.scan()
        blob = read(self.mf)
        with open(self.mf, "wb") as fh:
            fh.write(blob[:len(blob) // 2])
        rc, _, err = self.scan("--resume")
        self.assertIn(b"never reached the disk", err)

    def test_legacy_done_file_without_offsets_still_resumes(self):
        self.scan()
        legacy = []
        for c in read(self.done).split(b"\0"):
            if not c or c == fsw.DONE_MAGIC:
                continue
            legacy.append(c.split(b"\t", 1)[1])
        with open(self.done, "wb") as fh:
            fh.write(b"".join(c + b"\0" for c in legacy))
        rc, _, err = self.scan("--resume")
        self.assertEqual(rc, 0, err)
        self.assertIn(b"older fswalk", err)

    def _interrupt_once_walking(self, p, deadline=10.0):
        """Signal only once the walk is genuinely under way.

        Sleeping a fixed interval instead lands the signal during interpreter
        startup, which kills python before fswalk installs its handler and
        proves nothing about fswalk.
        """
        floor = len(fsw.DONE_MAGIC) + 1
        end = time.time() + deadline
        while time.time() < end:
            if p.poll() is not None:
                return False
            try:
                if os.path.getsize(self.done) > floor:
                    p.send_signal(signal.SIGINT)
                    return True
            except OSError:
                pass
            time.sleep(0.005)
        return False

    def test_interrupted_scans_reassemble_into_the_same_manifest(self):
        """The property that matters: however many times it is interrupted,
        the finished manifest matches one that ran straight through."""
        interrupted = 0
        for attempt in range(6):
            args = ["scan", self.tree, "-o", self.mf,
                    "--done-file", self.done, "-q"]
            if attempt:
                args.append("--resume")
            p = subprocess.Popen([sys.executable, FSWALK] + args,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            hit = self._interrupt_once_walking(p) if attempt < 3 else False
            out, err = p.communicate()
            interrupted += bool(hit)
            if attempt >= 3:
                # The last pass runs to completion and must succeed.
                self.assertEqual(p.returncode, 0, err)
                break
            # An interrupted pass may exit cleanly (0), through the top level
            # handler (130), or be killed outright by the signal (-2) when it
            # arrives during interpreter shutdown. All three are crashes the
            # done file is supposed to survive, so none of them is a failure
            # here; what matters is the manifest that comes out at the end.
        if not interrupted:                       # pragma: no cover
            self.skipTest("scan always finished before the interrupt landed")
        self.assertEqual(sorted(records(read(self.mf))),
                         sorted(records(read(self.fresh))),
                         "resumed manifest differs from a single-pass one")

    def test_resume_does_not_restat_finished_directories(self):
        """A finished directory is descended for its subdirectories but its
        contents are not stat'd again."""
        self.scan()
        before = read(self.mf)
        rc, _, err = self.scan("--resume")
        self.assertEqual(rc, 0, err)
        self.assertEqual(read(self.mf), before)
        self.assertIn(b"0 files", err, "a full resume should record no files")


# --------------------------------------------------------------------------
# du
# --------------------------------------------------------------------------


class DuTests(TmpTree):

    @classmethod
    def setUpClass(cls):
        super(DuTests, cls).setUpClass()
        cls.alldirs, cls.expect = naive_du(cls.recs)

    def du(self, *extra):
        rc, out, err = run("du", self.mf, *extra)
        self.assertEqual(rc, 0, err)
        return rows(out, 5)

    def test_matches_the_reference_rollup(self):
        got = dict((r[4], (int(r[0]), int(r[1]), int(r[2]), int(r[3])))
                   for r in self.du())
        self.assertEqual(set(got), self.alldirs)
        for d in self.alldirs:
            self.assertEqual(got[d], self.expect[d], d)

    def test_every_directory_appears_including_empty_ones(self):
        listed = set(r[4] for r in self.du())
        self.assertEqual(listed, self.alldirs)
        self.assertIn(os.path.join(self.root, b"empty"), listed)

    def test_hardlinked_content_counted_once_by_default(self):
        _, linked = naive_du(self.recs, count_links=True)
        counted = dict((r[4], int(r[0])) for r in self.du("--count-links"))
        deduped = dict((r[4], int(r[0])) for r in self.du())
        self.assertEqual(counted[self.root], linked[self.root][0])
        self.assertEqual(deduped[self.root], self.expect[self.root][0])
        self.assertGreater(counted[self.root], deduped[self.root],
                           "the tree has no hardlink to deduplicate")

    def test_depth_limits_the_listing(self):
        depth0 = self.root.count(b"/")
        for d in (0, 1, 2):
            listed = [r[4] for r in self.du("-d", d)]
            self.assertTrue(all(p.count(b"/") - depth0 <= d for p in listed))
        self.assertEqual([r[4] for r in self.du("-d", 0)], [self.root])

    def test_min_size_hides_smaller_directories(self):
        listed = self.du("--min-size", 8192)
        self.assertTrue(all(int(r[0]) >= 8192 for r in listed))

    def test_sort_orders_by_size_descending(self):
        allocs = [int(r[0]) for r in self.du("-S")]
        self.assertEqual(allocs, sorted(allocs, reverse=True))

    def test_default_order_is_by_path(self):
        paths = [r[4] for r in self.du()]
        self.assertEqual(paths, sorted(paths))

    def test_human_readable(self):
        for r in self.du("-H"):
            self.assertRegex(r[0].decode(), r"^\d+(\.\d)?[BKMGTP]$")

    def test_several_manifests_aggregate(self):
        """Sharded manifests add up.

        Deliberately two disjoint trees rather than the same manifest twice:
        hardlink deduplication is global across every manifest given, which is
        what you want when a link spans two shards, so feeding the same file
        in twice does not simply double.
        """
        other = os.path.join(self.tmp, "other")
        os.makedirs(os.path.join(other, "sub"))
        with open(os.path.join(other, "sub", "g"), "wb") as fh:
            fh.write(b"y" * 5000)
        omf = self.tmpfile("other.mf")
        rc, _, err = run("scan", other, "-o", omf, "-q")
        self.assertEqual(rc, 0, err)
        both = dict((r[4], int(r[0])) for r in self.du(omf))
        mine = dict((r[4], int(r[0])) for r in self.du())
        rc, out, err = run("du", omf)
        theirs = dict((r[4], int(r[0])) for r in rows(out, 5))
        self.assertEqual(both[self.root], mine[self.root])
        self.assertEqual(both[os.fsencode(other)], theirs[os.fsencode(other)])
        self.assertEqual(set(both), set(mine) | set(theirs))

    def test_hardlinks_are_deduplicated_across_manifests(self):
        """The same content named in two shards is still counted once."""
        one = dict((r[4], int(r[0])) for r in self.du())
        twice = dict((r[4], int(r[0])) for r in self.du(self.mf))
        hardlinked = [r for r in self.recs if r[4] > 1 and r[0] == b"f"]
        self.assertTrue(hardlinked, "fixture has no hardlink")
        self.assertEqual(twice[self.root],
                         one[self.root] * 2 - hardlinked[0][2])

    def test_reads_a_manifest_from_stdin(self):
        p = subprocess.Popen([sys.executable, FSWALK, "du", "-"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
        out, err = p.communicate(read(self.mf))
        self.assertEqual(p.returncode, 0, err)
        self.assertEqual(len(rows(out, 5)), len(self.alldirs))


class DuByUserTests(TmpTree):

    UIDS = [os.getuid(), 60001, 60002]

    @classmethod
    def setUpClass(cls):
        super(DuByUserTests, cls).setUpClass()
        synth_owners(cls.mf, cls.UIDS, cls.UIDS[0])
        cls.recs = records(read(cls.mf))
        cls.alldirs, cls.users, cls.expect = naive_by_user(cls.recs)

    def by_user(self, *extra):
        rc, out, err = run("du", "--by-user", self.mf, *extra)
        self.assertEqual(rc, 0, err)
        return dict((int(r[1]), (int(r[2]), int(r[3]), int(r[4])))
                    for r in rows(out, 5))

    def by_user_dirs(self, *extra):
        rc, out, err = run("du", "--by-user-dirs", self.mf, *extra)
        self.assertEqual(rc, 0, err)
        return rows(out, 7)

    def test_totals_match_the_reference(self):
        got = self.by_user()
        for uid in self.UIDS:
            self.assertEqual(got[uid], self.expect[(uid, self.root)], uid)

    def test_every_cell_matches_the_reference(self):
        for row in self.by_user_dirs():
            uid, path = int(row[1]), row[6]
            self.assertEqual((int(row[2]), int(row[3]), int(row[4])),
                             self.expect[(uid, path)], "%d %s" % (uid, path))

    def test_root_row_equals_the_total(self):
        totals = self.by_user()
        for row in self.by_user_dirs():
            if row[6] == self.root:
                self.assertEqual((int(row[2]), int(row[3]), int(row[4])),
                                 totals[int(row[1])])

    def test_report_is_the_full_cross_product(self):
        got = self.by_user_dirs()
        self.assertEqual(len(got), len(self.UIDS) * len(self.alldirs))
        for uid in self.UIDS:
            self.assertEqual(set(r[6] for r in got if int(r[1]) == uid),
                             self.alldirs, uid)

    def test_rollup_crosses_directories_owned_by_someone_else(self):
        """These users own no directory at all, only files beneath other
        people's. Before the skeleton was kept the chain broke at the first
        directory they did not own and the root total came out zero."""
        for uid in self.UIDS[1:]:
            self.assertGreater(self.expect[(uid, self.root)][0], 0,
                               "fixture gives uid %d nothing to find" % uid)
            self.assertEqual(self.by_user()[uid][0],
                             self.expect[(uid, self.root)][0], uid)

    def test_totals_partition_plain_du(self):
        rc, out, err = run("du", self.mf)
        self.assertEqual(rc, 0, err)
        plain = dict((r[4], (int(r[0]), int(r[2]))) for r in rows(out, 5))
        totals = self.by_user()
        self.assertEqual(sum(v[0] for v in totals.values()), plain[self.root][0])
        self.assertEqual(sum(v[2] for v in totals.values()), plain[self.root][1])

    def test_ordering_is_descending(self):
        allocs = [v[0] for v in self.by_user().values()]
        self.assertEqual(allocs, sorted(allocs, reverse=True))
        per_user = {}
        for row in self.by_user_dirs():
            per_user.setdefault(int(row[1]), []).append(int(row[2]))
        for uid, seq in per_user.items():
            self.assertEqual(seq, sorted(seq, reverse=True), uid)

    def test_user_filter_selects_exactly_that_user(self):
        uid = self.UIDS[1]
        self.assertEqual(self.by_user_dirs("--user", uid),
                         [r for r in self.by_user_dirs() if int(r[1]) == uid])

    def test_plain_user_filter_rolls_up_through_foreign_directories(self):
        """du --user has to keep the directory skeleton. Dropping directories
        the user does not own breaks the chain at the first one, and the total
        for the tree never appears at all - which is the number you ran it
        for. Separate code path from --by-user, so tested separately."""
        for uid in self.UIDS[1:]:
            rc, out, err = run("du", "--user", uid, self.mf)
            self.assertEqual(rc, 0, err)
            got = dict((r[4], int(r[0])) for r in rows(out, 5))
            self.assertIn(self.root, got, "no total for the tree root")
            self.assertEqual(got[self.root], self.expect[(uid, self.root)][0])
            self.assertEqual(set(got), self.alldirs,
                             "every directory should still be listed")

    def test_names_resolve_and_orphans_are_marked(self):
        rc, out, err = run("du", "--by-user", self.mf)
        self.assertEqual(rc, 0, err)
        names = dict((int(r[1]), r[0].decode()) for r in rows(out, 5))
        for uid in self.UIDS:
            try:
                want = pwd.getpwuid(uid).pw_name
            except KeyError:
                want = "<ORPHANED>"
            self.assertEqual(names[uid], want, uid)

    def test_depth_and_min_size_bound_the_report(self):
        depth0 = self.root.count(b"/")
        shallow = self.by_user_dirs("-d", 1)
        self.assertTrue(all(r[6].count(b"/") - depth0 <= 1 for r in shallow))
        self.assertLess(len(shallow), len(self.by_user_dirs()))
        self.assertTrue(all(int(r[2]) >= 1
                            for r in self.by_user_dirs("--min-size", 1)))


class IdsTests(TmpTree):

    def test_totals_cover_every_record(self):
        rc, out, err = run("ids", self.mf)
        self.assertEqual(rc, 0, err)
        text = out.decode()
        me = pwd.getpwuid(os.getuid())
        self.assertIn(me.pw_name, text)
        self.assertIn("USERS", text)
        self.assertIn("GROUPS", text)
        line = [l for l in text.splitlines()
                if l.startswith(str(os.getuid()) + " ")][0]
        self.assertEqual(int(line.split()[-1]), len(self.recs),
                         "count should cover every entry, not just files")

    def test_orphaned_ids_are_flagged(self):
        alt = self.tmpfile("orphan.mf")
        shutil.copy(self.mf, alt)
        synth_owners(alt, [60001], 60001)
        rc, out, err = run("ids", alt)
        self.assertEqual(rc, 0, err)
        self.assertIn(b"<ORPHANED>", out)
        self.assertIn(b"entries", out)


@unittest.skipUnless(have_xattrs(tempfile.gettempdir()), "no xattr support")
class XattrTests(TmpTree):

    xattrs = True

    @classmethod
    def setUpClass(cls):
        super(XattrTests, cls).setUpClass()
        os.setxattr(os.path.join(cls.tree, "a/f1"), "user.alpha", b"one")
        os.setxattr(os.path.join(cls.tree, "a/b/f2"), "user.beta", b"\x00\xffraw")
        rc, _, err = run("scan", cls.tree, "-o", cls.mf, "-q", "--xattrs")
        assert rc == 0, err

    def test_attributes_are_captured_and_listed(self):
        rc, out, err = run("xattrs", self.mf)
        self.assertEqual(rc, 0, err)
        self.assertIn(b"user.alpha\tone", out)

    def test_binary_values_are_base64(self):
        rc, out, _ = run("xattrs", "--name", "user.beta", self.mf)
        self.assertIn(b"b64:", out)

    def test_force_base64(self):
        rc, out, _ = run("xattrs", "--name", "user.alpha", "--base", self.mf)
        self.assertIn(b"b64:", out)

    def test_name_and_path_filters(self):
        rc, out, _ = run("xattrs", "--name", "alpha", self.mf)
        self.assertIn(b"user.alpha", out)
        self.assertNotIn(b"user.beta", out)
        rc, out, _ = run("xattrs", "--path", "f2", self.mf)
        self.assertIn(b"user.beta", out)
        self.assertNotIn(b"user.alpha", out)

    def test_files_only_lists_every_path_carrying_an_attribute(self):
        """Attributes live on the inode, so a hardlink to a labelled file is
        labelled too - the count is paths, not files you called setxattr on."""
        expected = set()
        for dirpath, dirnames, filenames in os.walk(os.fsencode(self.tree)):
            for name in [b""] + [os.path.join(dirpath, n)
                                 for n in dirnames + filenames]:
                p = name or dirpath
                try:
                    if os.listxattr(p, follow_symlinks=False):
                        expected.add(p)
                except OSError:
                    pass
        rc, out, err = run("xattrs", "--files-only", self.mf)
        self.assertEqual(rc, 0, err)
        self.assertEqual(set(l for l in out.split(b"\n") if l), expected)

    def test_summary_counts_attributes_and_paths(self):
        rc, out, err = run("xattrs", "--files-only", self.mf)
        npaths = len([l for l in out.split(b"\n") if l])
        nattrs = sum(1 for rec in read(self.mf).split(b"\0")
                     if rec[:2] == b"x\t")
        rc, out, err = run("xattrs", "--summary", self.mf)
        self.assertEqual(rc, 0, err)
        self.assertIn(b"ATTRIBUTE", out)
        self.assertIn(b"%d attributes across %d paths" % (nattrs, npaths), out)

    def test_manifest_without_xattrs_says_so(self):
        plain = self.tmpfile("plain.mf")
        run("scan", self.tree, "-o", plain, "-q")
        rc, out, err = run("xattrs", plain)
        self.assertIn(b"was it scanned with --xattrs", err)


# --------------------------------------------------------------------------
# modperms
# --------------------------------------------------------------------------


class ModpermsTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fswalk-modperms-")
        self.tree = os.path.join(self.tmp, "tree")
        os.makedirs(os.path.join(self.tree, "sub"))
        for rel in ("f", "sub/g"):
            with open(os.path.join(self.tree, rel), "w") as fh:
                fh.write("x")
            os.chmod(os.path.join(self.tree, rel), 0o664)
        os.symlink("f", os.path.join(self.tree, "link"))
        os.chmod(os.path.join(self.tree, "sub"), 0o775)
        os.chmod(self.tree, 0o775)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def mode(self, rel=""):
        p = os.path.join(self.tree, rel) if rel else self.tree
        return stat.S_IMODE(os.lstat(p).st_mode)

    def modperms(self, *args):
        return run("modperms", *(list(args) + ["-q", self.tree]))

    def nobackup(self, *args):
        return self.modperms(*(list(args) + ["--no-backup"]))

    def test_nothing_to_do_is_refused(self):
        rc, _, err = self.modperms()
        self.assertEqual(rc, 2)
        self.assertIn(b"nothing to do", err)

    def test_applies_a_symbolic_mode(self):
        rc, _, err = self.nobackup("--mode", "g-w")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("f"), 0o644)
        self.assertEqual(self.mode("sub"), 0o755)

    def test_file_and_dir_modes_are_separate(self):
        rc, _, err = self.nobackup("--file-mode", "0600", "--dir-mode", "2750")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("f"), 0o600)
        self.assertEqual(self.mode("sub"), 0o2750)

    def test_umask_clears_bits(self):
        rc, _, err = self.nobackup("--umask", "027")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("f"), 0o640)
        self.assertEqual(self.mode("sub"), 0o750)

    def test_dry_run_changes_nothing(self):
        before = (self.mode("f"), self.mode("sub"))
        rc, out, err = self.nobackup("--mode", "a=r", "-n")
        self.assertEqual(rc, 2, "a=r strips traversal and should be refused")
        rc, out, err = self.nobackup("--mode", "go-rwx", "-n")
        self.assertEqual(rc, 0, err)
        self.assertEqual((self.mode("f"), self.mode("sub")), before)
        self.assertIn(b"would change", err)

    def test_type_filter(self):
        rc, _, err = self.nobackup("--mode", "g-w", "--type", "f")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("f"), 0o644)
        self.assertEqual(self.mode("sub"), 0o775, "directories untouched")

    def test_symlinks_never_get_a_mode(self):
        target_before = self.mode("f")
        rc, _, err = self.nobackup("--mode", "a=rwx", "--type", "l")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("f"), target_before)
        self.assertEqual(self.mode("link"), 0o777, "symlink itself unchanged")

    # -- the guards --------------------------------------------------------

    def test_octal_mode_without_execute_is_refused(self):
        rc, _, err = self.nobackup("--mode", "0644")
        self.assertEqual(rc, 2)
        self.assertIn(b"refusing", err)
        self.assertEqual(self.mode("sub"), 0o775)

    def test_file_mode_does_not_smuggle_an_unsafe_dir_mode_past_the_guard(self):
        """--file-mode used to rebind the spec the guard was looking at,
        leaving --mode's unsafe octal on directories unchecked."""
        rc, _, err = self.nobackup("--mode", "0600", "--file-mode", "0644")
        self.assertEqual(rc, 2)
        self.assertEqual(self.mode("sub"), 0o775)

    def test_symbolic_modes_and_umasks_are_guarded_too(self):
        for args in (("--mode", "a-x"), ("--mode", "a=rw"), ("--umask", "111")):
            rc, _, err = self.nobackup(*args)
            self.assertEqual(rc, 2, args)
            self.assertIn(b"refusing", err)
            self.assertEqual(self.mode("sub"), 0o775, args)

    def test_explicit_dir_mode_is_trusted(self):
        rc, _, err = self.nobackup("--dir-mode", "0700", "--file-mode", "0600")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("sub"), 0o700)

    def test_type_excluding_directories_skips_the_guard(self):
        for t in ("f", "l"):
            rc, _, err = self.nobackup("--mode", "0644", "--type", t)
            self.assertEqual(rc, 0, err)

    def test_mode_and_umask_are_mutually_exclusive(self):
        rc, _, err = self.nobackup("--mode", "g+w", "--umask", "027")
        self.assertEqual(rc, 2)
        self.assertIn(b"not allowed with", err)

    def test_bare_who_is_refused(self):
        rc, _, err = self.nobackup("--mode", "+w")
        self.assertEqual(rc, 2)
        self.assertIn(b"explicit u, g, o or a", err)

    # -- the pre-image -----------------------------------------------------

    def test_backup_records_the_previous_state_and_restores_it(self):
        backup = os.path.join(self.tmp, "pre.mf")
        before = (self.mode("f"), self.mode("sub"))
        rc, _, err = self.modperms("--mode", "g-w", "--backup", backup)
        self.assertEqual(rc, 0, err)
        self.assertNotEqual((self.mode("f"), self.mode("sub")), before)
        rc, _, err = run("restore", "--no-owner", "--no-times", backup)
        self.assertEqual(rc, 0, err)
        self.assertEqual((self.mode("f"), self.mode("sub")), before)

    def test_preimage_is_private(self):
        backup = os.path.join(self.tmp, "pre.mf")
        rc, _, err = self.modperms("--mode", "g-w", "--backup", backup)
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(os.lstat(backup).st_mode), 0o600)

    def test_preimage_will_not_follow_a_symlink(self):
        """modperms is the subcommand run as root, so a symlink planted at the
        pre-image path must not be written through."""
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "w") as fh:
            fh.write("SENSITIVE")
        trap = os.path.join(self.tmp, "trap.mf")
        os.symlink(victim, trap)
        rc, _, err = self.modperms("--mode", "g-w", "--backup", trap)
        self.assertEqual(rc, 2)
        self.assertIn(b"symlink", err)
        self.assertEqual(read(victim), b"SENSITIVE")

    def test_preimage_will_not_overwrite_an_existing_file(self):
        backup = os.path.join(self.tmp, "pre.mf")
        with open(backup, "w") as fh:
            fh.write("EARLIER PREIMAGE")
        rc, _, err = self.modperms("--mode", "g-w", "--backup", backup)
        self.assertEqual(rc, 2)
        self.assertIn(b"already exists", err)
        self.assertEqual(read(backup), b"EARLIER PREIMAGE")

    def test_no_backup_leaves_nothing_behind(self):
        before = set(os.listdir(tempfile.gettempdir()))
        rc, _, err = self.nobackup("--mode", "g-w")
        self.assertEqual(rc, 0, err)
        new = set(os.listdir(tempfile.gettempdir())) - before
        self.assertFalse([n for n in new if "fswalk" in n],
                         "temporary pre-image not cleaned up: %s" % new)

    def test_exclude_and_xdev_are_accepted(self):
        rc, _, err = self.nobackup("--mode", "g-w", "-x", "/sub", "--xdev")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("sub"), 0o775, "excluded subtree untouched")

    def test_owner_to_self_is_a_noop_that_succeeds(self):
        me = pwd.getpwuid(os.getuid()).pw_name
        rc, _, err = self.nobackup("--owner", me)
        self.assertEqual(rc, 0, err)

    def test_unknown_owner_is_refused(self):
        rc, _, err = self.nobackup("--owner", "nosuchuser-xyzzy")
        self.assertEqual(rc, 2)
        self.assertIn(b"no such user", err)


# --------------------------------------------------------------------------
# restore and verify
# --------------------------------------------------------------------------


class RestoreVerifyTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fswalk-restore-")
        self.tree = build_tree(os.path.join(self.tmp, "tree"))
        self.root = os.fsencode(self.tree)
        self.mf = os.path.join(self.tmp, "m.mf")
        rc, _, err = run("scan", self.tree, "-o", self.mf, "-q")
        assert rc == 0, err

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def mode(self, rel):
        return stat.S_IMODE(os.lstat(os.path.join(self.tree, rel)).st_mode)

    def test_verify_is_quiet_and_zero_on_an_untouched_tree(self):
        rc, out, err = run("verify", self.mf)
        self.assertEqual(rc, 0, err)
        self.assertIn(b"would change 0", err)

    def test_verify_exits_nonzero_on_drift(self):
        os.chmod(os.path.join(self.tree, "a/f1"), 0o777)
        rc, out, err = run("verify", self.mf)
        self.assertEqual(rc, 1, "drift must reach the exit status")
        self.assertIn(b"mode 0777 -> 0640", out)

    def test_restore_puts_the_modes_back(self):
        os.chmod(os.path.join(self.tree, "a/f1"), 0o777)
        os.chmod(os.path.join(self.tree, "a/b"), 0o700)
        rc, _, err = run("restore", "--no-owner", self.mf)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("a/f1"), 0o640)
        self.assertEqual(self.mode("a/b"), 0o750)
        self.assertEqual(run("verify", self.mf)[0], 0)

    def test_restore_puts_the_times_back(self):
        p = os.path.join(self.tree, "a/f1")
        before = os.lstat(p).st_mtime_ns
        os.utime(p, ns=(1000000000, 1000000000))
        rc, _, err = run("restore", "--no-owner", self.mf)
        self.assertEqual(rc, 0, err)
        self.assertEqual(os.lstat(p).st_mtime_ns, before)

    def test_no_mode_and_no_times_are_honoured(self):
        p = os.path.join(self.tree, "a/f1")
        os.chmod(p, 0o777)
        os.utime(p, ns=(1000000000, 1000000000))
        rc, _, err = run("restore", "--no-owner", "--no-mode", self.mf)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("a/f1"), 0o777, "mode should be left alone")
        self.assertNotEqual(os.lstat(p).st_mtime_ns, 1000000000)

    def test_dry_run_reports_without_changing(self):
        os.chmod(os.path.join(self.tree, "a/f1"), 0o777)
        rc, out, err = run("restore", "--no-owner", "-n", self.mf)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("a/f1"), 0o777)
        self.assertIn(b"would change", err)

    def test_chmod_is_never_followed_through_a_symlink(self):
        """The manifest says this path is a plain file. If it is a symlink by
        the time the change lands, the target must not be touched."""
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "w") as fh:
            fh.write("v")
        os.chmod(victim, 0o600)
        bait = os.path.join(self.tree, "a/b/f2")
        os.unlink(bait)
        os.symlink(victim, bait)
        rc, out, err = run("restore", "--no-owner", "--no-times", "-v", self.mf)
        self.assertEqual(stat.S_IMODE(os.lstat(victim).st_mode), 0o600,
                         "mode applied through the symlink")
        self.assertIn(b"type mismatch", err)

    def test_chmod_goes_through_the_pinned_helper(self):
        """Re-resolving the path at chmod time reopens the window between the
        lstat and the change. There is no way to see the difference from
        outside without winning the race, so check the call itself."""
        import argparse
        p = os.path.join(self.tree, "a/f1")
        os.chmod(p, 0o777)
        want = os.fsencode(p)
        rec = [r for r in fsw.read_manifest([self.mf]) if r.path == want][0]
        opts = argparse.Namespace(
            subtrees=[], old_root=None, new_root=None, owner=False, mode=True,
            times=False, xattrs=False, report_missing=False,
            strict_missing=False, verbose=False)
        app = fsw.Applier(opts)
        calls = []
        real = fsw._chmod_pinned

        def spy(path, mode, st):
            calls.append((path, mode))
            return real(path, mode, st)

        fsw._chmod_pinned = spy
        try:
            app.apply(rec, False)
        finally:
            fsw._chmod_pinned = real
        self.assertEqual(calls, [(want, rec.mode)],
                         "chmod did not go through the inode-pinning path")
        self.assertEqual(self.mode("a/f1"), rec.mode)

    def test_type_mismatch_skips_the_entry_whole(self):
        """A recorded file that is now a directory would have the file's mode
        applied and lose its traversal bit."""
        p = os.path.join(self.tree, "a/f4")
        os.unlink(p)
        os.mkdir(p, 0o755)
        rc, out, err = run("restore", "--no-owner", "--no-times", "-v", self.mf)
        self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o755)
        self.assertIn(b"type mismatch", err)
        self.assertIn(b"f in manifest, d on disk", out)

    def test_verify_reports_a_type_mismatch_as_drift(self):
        p = os.path.join(self.tree, "a/f4")
        os.unlink(p)
        os.mkdir(p, 0o755)
        self.assertEqual(run("verify", "--no-times", self.mf)[0], 1)

    def test_missing_entries_are_counted_not_fatal(self):
        os.unlink(os.path.join(self.tree, "a/f4"))
        rc, out, err = run("restore", "--no-owner", "--no-times", self.mf)
        self.assertEqual(rc, 0)
        self.assertIn(b"1 missing", err)
        rc, out, err = run("restore", "--no-owner", "--no-times",
                           "--report-missing", "--strict-missing", self.mf)
        self.assertEqual(rc, 1)
        self.assertIn(b"missing\t", err)

    def test_subtree_limits_what_is_touched(self):
        # a/f4 has only one name. a/f1 would not do: it is hardlinked to
        # a/b/hard, which is inside the subtree, and a mode belongs to the
        # inode rather than to the name.
        os.chmod(os.path.join(self.tree, "a/f4"), 0o777)
        os.chmod(os.path.join(self.tree, "a/b/f2"), 0o777)
        rc, _, err = run("restore", "--no-owner", "--no-times", "--subtree",
                         os.path.join(self.tree, "a/b"), self.mf)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mode("a/f4"), 0o777, "outside the subtree")
        self.assertNotEqual(self.mode("a/b/f2"), 0o777)
        self.assertIn(b"outside scope", err)

    def test_root_rewrites_the_prefix_and_restricts(self):
        copy = os.path.join(self.tmp, "copy")
        shutil.copytree(os.path.join(self.tree, "a", "b"),
                        os.path.join(copy, "b"), symlinks=True)
        os.chmod(os.path.join(copy, "b"), 0o700)
        rc, _, err = run("restore", "--no-owner", "--no-times", "--root",
                         "%s=%s" % (os.path.join(self.tree, "a", "b"),
                                    os.path.join(copy, "b")), self.mf)
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(copy, "b")).st_mode),
                         0o750)

    def test_scope_that_matches_nothing_says_so(self):
        rc, _, err = run("restore", "--subtree", "/nowhere/at/all", self.mf)
        self.assertIn(b"every manifest entry was filtered out", err)

    def test_corrupt_manifest_is_reported_and_fatal(self):
        bad = os.path.join(self.tmp, "bad.mf")
        recs = [r for r in read(self.mf).split(b"\0") if r]
        recs[1] = recs[1].replace(b"\t", b" ", 4)
        with open(bad, "wb") as fh:
            fh.write(b"".join(r + b"\0" for r in recs[:-1]) + recs[-1][:20])
        for cmd in ("du", "ids", "verify"):
            rc, out, err = run(cmd, bad)
            self.assertEqual(rc, 1, cmd)
            self.assertIn(b"unreadable manifest record", err)
            self.assertIn(b"cut off at end of file", err)

    def test_a_malformed_record_on_its_own_is_reported(self):
        """The tail here is intact, so only the malformed-record path can
        account for the warning."""
        bad = os.path.join(self.tmp, "malformed.mf")
        recs = [r for r in read(self.mf).split(b"\0") if r]
        recs[1] = recs[1].replace(b"\t", b" ", 4)
        with open(bad, "wb") as fh:
            fh.write(b"".join(r + b"\0" for r in recs))
        rc, out, err = run("du", bad)
        self.assertEqual(rc, 1)
        self.assertIn(b"1 malformed", err)
        self.assertNotIn(b"cut off", err)

    def test_unreadable_manifest_is_reported_not_a_traceback(self):
        rc, out, err = run("du", os.path.join(self.tmp, "nosuch.mf"))
        self.assertEqual(rc, 1)
        self.assertIn(b"cannot read manifest", err)
        self.assertNotIn(b"Traceback", err)

    def test_jobs_must_be_at_least_one(self):
        rc, _, err = run("verify", "-j", "0", self.mf)
        self.assertEqual(rc, 2)


@unittest.skipUnless(have_xattrs(tempfile.gettempdir()), "no xattr support")
class XattrRestoreTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fswalk-xrestore-")
        self.tree = os.path.join(self.tmp, "tree")
        os.makedirs(self.tree)
        self.f = os.path.join(self.tree, "f")
        with open(self.f, "w") as fh:
            fh.write("x")
        os.setxattr(self.f, "user.keep", b"value")
        self.mf = os.path.join(self.tmp, "m.mf")
        rc, _, err = run("scan", self.tree, "-o", self.mf, "-q", "--xattrs")
        assert rc == 0, err

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_verify_xattrs_notices_a_removed_attribute(self):
        os.removexattr(self.f, "user.keep")
        rc, out, err = run("verify", "--xattrs", "--no-times", self.mf)
        self.assertEqual(rc, 1, "a missing attribute is drift")
        self.assertIn(b"xattr user.keep missing", out)

    def test_verify_xattrs_notices_a_changed_value(self):
        os.setxattr(self.f, "user.keep", b"different")
        rc, out, err = run("verify", "--xattrs", "--no-times", self.mf)
        self.assertEqual(rc, 1)
        self.assertIn(b"xattr user.keep differs", out)

    def test_verify_without_the_flag_ignores_attributes(self):
        os.removexattr(self.f, "user.keep")
        self.assertEqual(run("verify", "--no-times", self.mf)[0], 0)

    def test_restore_puts_the_attribute_back(self):
        os.setxattr(self.f, "user.keep", b"different")
        rc, _, err = run("restore", "--xattrs", "--no-owner", "--no-times",
                         self.mf)
        self.assertEqual(rc, 0, err)
        self.assertEqual(os.getxattr(self.f, "user.keep"), b"value")
        self.assertEqual(run("verify", "--xattrs", "--no-times", self.mf)[0], 0)


class OddNameTests(unittest.TestCase):
    """Non-ASCII names and embedded carriage returns, end to end.

    Every odd name is both a directory and a file inside it, so each one
    reaches the worker threads (files) and the main-thread directory pass,
    which is where an exception used to abandon the run. Each command runs
    under every STRICT_STDOUT setting, since a forgiving stdout hides the
    failure.
    """

    FMODE, DMODE = 0o640, 0o750

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fswalk-oddname-")
        self.tree = os.path.join(self.tmp, "tree")
        self.root = os.fsencode(self.tree)
        os.makedirs(self.tree)
        self.dirs, self.files = [], []
        for odd in ODD_NAMES:
            d = os.path.join(self.root, odd)
            f = os.path.join(d, odd)
            os.mkdir(d)
            with open(f, "wb") as fh:
                fh.write(b"x")
            os.chmod(f, self.FMODE)
            os.chmod(d, self.DMODE)
            self.dirs.append(d)
            self.files.append(f)
        self.mf = os.path.join(self.tmp, "m.mf")
        rc, _, err = run("scan", self.tree, "-o", self.mf, "-q")
        assert rc == 0, err

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def drift(self):
        for f in self.files:
            os.chmod(f, 0o777)
        for d in self.dirs:
            os.chmod(d, 0o700)

    def modes(self):
        return [stat.S_IMODE(os.lstat(p).st_mode)
                for p in self.files + self.dirs]

    def assertClean(self, err):
        self.assertNotIn(b"Traceback", err)
        self.assertNotIn(b"worker error", err)

    def assertReported(self, out, tail_f, tail_d):
        for f in self.files:
            self.assertIn(f + b"\t" + tail_f + b"\n", out)
        for d in self.dirs:
            self.assertIn(d + b"\t" + tail_d + b"\n", out)

    def test_scan_records_every_name_exactly(self):
        got = paths_in(read(self.mf))
        for p in self.dirs + self.files:
            self.assertIn(p, got)
        self.assertEqual(len(got), 1 + len(self.dirs) + len(self.files))

    def test_verify_untouched_tree(self):
        for enc in STRICT_STDOUT:
            with self.subTest(enc=enc):
                rc, out, err = run("verify", "--no-times", self.mf,
                                   env={"PYTHONIOENCODING": enc})
                self.assertClean(err)
                self.assertEqual(rc, 0, err)
                self.assertIn(b"would change 0", err)

    def test_verify_reports_drift_on_every_name(self):
        self.drift()
        for enc in STRICT_STDOUT:
            with self.subTest(enc=enc):
                rc, out, err = run("verify", "--no-times", self.mf,
                                   env={"PYTHONIOENCODING": enc})
                self.assertClean(err)
                self.assertEqual(rc, 1, err)
                self.assertReported(out, b"mode 0777 -> 0640",
                                    b"mode 0700 -> 0750")
                self.assertIn(b"would change %d" % (2 * len(ODD_NAMES)), err)

    def test_restore_dry_run_reports_every_name(self):
        self.drift()
        before = self.modes()
        for enc in STRICT_STDOUT:
            with self.subTest(enc=enc):
                rc, out, err = run("restore", "--no-owner", "--no-times",
                                   "-n", self.mf,
                                   env={"PYTHONIOENCODING": enc})
                self.assertClean(err)
                self.assertEqual(rc, 0, err)
                self.assertReported(out, b"mode 0777 -> 0640",
                                    b"mode 0700 -> 0750")
                self.assertEqual(self.modes(), before)

    def test_restore_verbose_finishes_the_whole_tree(self):
        for enc in STRICT_STDOUT:
            with self.subTest(enc=enc):
                self.drift()
                rc, out, err = run("restore", "--no-owner", "--no-times",
                                   "-v", self.mf,
                                   env={"PYTHONIOENCODING": enc})
                self.assertClean(err)
                self.assertEqual(rc, 0, err)
                self.assertReported(out, b"mode 0777 -> 0640",
                                    b"mode 0700 -> 0750")
                self.assertEqual(
                    self.modes(),
                    [self.FMODE] * len(self.files)
                    + [self.DMODE] * len(self.dirs))
                self.assertEqual(run("verify", "--no-times", self.mf)[0], 0)

    def test_modperms_reports_and_applies_every_name(self):
        for enc in STRICT_STDOUT:
            with self.subTest(enc=enc):
                for f in self.files:
                    os.chmod(f, self.FMODE)
                for d in self.dirs:
                    os.chmod(d, self.DMODE)
                env = {"PYTHONIOENCODING": enc}
                rc, out, err = run("modperms", "--mode", "g+w", "-n", "-q",
                                   "--no-backup", self.tree, env=env)
                self.assertClean(err)
                self.assertEqual(rc, 0, err)
                self.assertReported(out, b"mode 0640 -> 0660",
                                    b"mode 0750 -> 0770")
                self.assertEqual(
                    self.modes(),
                    [self.FMODE] * len(self.files)
                    + [self.DMODE] * len(self.dirs))
                rc, out, err = run("modperms", "--mode", "g+w", "-v", "-q",
                                   "--no-backup", self.tree, env=env)
                self.assertClean(err)
                self.assertEqual(rc, 0, err)
                self.assertReported(out, b"mode 0640 -> 0660",
                                    b"mode 0750 -> 0770")
                self.assertEqual(
                    self.modes(),
                    [0o660] * len(self.files) + [0o770] * len(self.dirs))

    def test_type_mismatch_is_reported_by_name(self):
        for f in self.files:
            os.unlink(f)
            os.mkdir(f, 0o755)
        for enc in STRICT_STDOUT:
            with self.subTest(enc=enc):
                rc, out, err = run("verify", "--no-times", self.mf,
                                   env={"PYTHONIOENCODING": enc})
                self.assertClean(err)
                self.assertEqual(rc, 1, err)
                for f in self.files:
                    self.assertIn(
                        f + b"\ttype f in manifest, d on disk; skipped\n", out)

    @unittest.skipUnless(have_xattrs(tempfile.gettempdir()),
                         "no xattr support")
    def test_xattr_drift_is_reported_by_name(self):
        for f in self.files:
            os.setxattr(f, b"user.odd\xff", b"v")
        xmf = os.path.join(self.tmp, "x.mf")
        rc, _, err = run("scan", self.tree, "-o", xmf, "-q", "--xattrs")
        self.assertEqual(rc, 0, err)
        for f in self.files:
            os.removexattr(f, b"user.odd\xff")
        for enc in STRICT_STDOUT:
            with self.subTest(enc=enc):
                rc, out, err = run("verify", "--xattrs", "--no-times", xmf,
                                   env={"PYTHONIOENCODING": enc})
                self.assertClean(err)
                self.assertEqual(rc, 1, err)
                for f in self.files:
                    self.assertIn(f + b"\txattr user.odd\xff missing\n", out)


if __name__ == "__main__":
    unittest.main()
