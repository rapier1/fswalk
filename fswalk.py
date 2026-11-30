#!/usr/bin/env python3
#
# Copyright (c) 2026 The Board of Trustees of Carnegie Mellon University.
#
# Author: Chris Rapier <rapier@psc.edu>
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
# LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

"""fswalk - parallel filesystem walk, manifest, and disk usage rollup.

Single file, standard library only, Python 3.6+.

Subcommands:
  scan     walk a tree and emit a NUL-delimited manifest
  du       roll a manifest up into du-like per-directory totals
  ids      summarise usage by uid/gid and flag orphaned IDs
  xattrs   list extended attributes and ACLs recorded in a manifest
  modperms change ownership and permissions across a live tree
  restore  reapply ownership, permissions and timestamps from a manifest
  verify   report where the tree has drifted from a manifest
  errors   show errors recorded during a scan

Manifest format: NUL-terminated records, tab-separated fields, path LAST:

    type \t uid \t gid \t mode \t nlink \t size \t blocks \t mtime \t atime \t dev \t ino \t path \0

Extended attributes, when captured with --xattrs, get their own records:

    x \t base64(name) \t base64(value) \t path \0

  type    f=regular d=directory l=symlink o=other(fifo/sock/dev)
  mode    octal permission bits, no leading zeros
  size    apparent size in bytes (st_size)
  blocks  allocated size in bytes (st_blocks * 512)
  mtime   modification time in integer nanoseconds
  atime   access time in integer nanoseconds
  dev,ino device and inode number, for hardlink detection

Paths are written as raw bytes, so filenames that are not valid UTF-8 round
trip exactly. Path is the last field so embedded tabs, spaces and newlines
in filenames are unambiguous when split on the first N tabs.
"""

import argparse
import base64
import collections
import re
import struct
import errno
import tempfile
import os
import stat as statmod
import sys
import threading
import time

import queue

__version__ = "1.0"

REC_SEP = b"\0"
FLD_SEP = b"\t"
NFIELDS = 12
XFIELDS = 4

# First record of a done file that carries manifest offsets. Older done files
# have no such marker and hold bare paths.
DONE_MAGIC = b"#fswalk-done-2"

Rec = collections.namedtuple(
    "Rec", "typ uid gid mode nlink size blocks mtime atime dev ino path"
)
XRec = collections.namedtuple("XRec", "name value path")


# --------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------


class Writer(object):
    """Serialises output from the worker threads onto one stream."""

    def __init__(self, stream, done_stream, err_stream, base_offset=0,
                 done_offsets=True):
        self.stream = stream
        self.done_stream = done_stream
        self.err_stream = err_stream
        self.q = queue.Queue(maxsize=512)
        self.bytes_written = 0
        self.base_offset = base_offset
        self.done_offsets = done_offsets
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True
        self.thread.start()

    def put(self, records, done_path, errors):
        self.q.put((records, done_path, errors))

    def _run(self):
        while True:
            item = self.q.get()
            if item is None:
                self.q.task_done()
                return
            records, done_path, errors = item
            try:
                if records:
                    self.stream.write(records)
                    self.bytes_written += len(records)
                if done_path is not None and self.done_stream is not None:
                    # Write-ahead ordering: the manifest reaches the OS before
                    # the directory is admitted to be finished. The done file
                    # may then lag the manifest after a crash, which costs a
                    # rescan, but it can never lead it, which would cost the
                    # records themselves. The offset records how long the
                    # manifest was once this directory was in it, so --resume
                    # can cut the interrupted run's tail back off.
                    self.stream.flush()
                    if self.done_offsets:
                        done_path = b"%d\t%s" % (
                            self.base_offset + self.bytes_written, done_path
                        )
                    self.done_stream.write(done_path + REC_SEP)
                for msg in errors:
                    self.err_stream.write(msg)
            except Exception as exc:  # keep the walk alive
                sys.stderr.write("writer error: %r\n" % (exc,))
            self.q.task_done()

    def close(self):
        self.q.put(None)
        self.thread.join()
        for s in (self.stream, self.done_stream, self.err_stream):
            if s is not None and s not in (sys.stdout.buffer, sys.stderr.buffer):
                try:
                    s.flush()
                    s.close()
                except Exception:
                    pass
            elif s is not None:
                s.flush()


def _typechar(mode):
    if statmod.S_ISREG(mode):
        return b"f"
    if statmod.S_ISDIR(mode):
        return b"d"
    if statmod.S_ISLNK(mode):
        return b"l"
    return b"o"


def _record(st, path_bytes):
    return FLD_SEP.join(
        (
            _typechar(st.st_mode),
            b"%d" % st.st_uid,
            b"%d" % st.st_gid,
            b"%o" % statmod.S_IMODE(st.st_mode),
            b"%d" % st.st_nlink,
            b"%d" % st.st_size,
            b"%d" % (st.st_blocks * 512),
            b"%d" % st.st_mtime_ns,
            b"%d" % st.st_atime_ns,
            b"%d" % st.st_dev,
            b"%d" % st.st_ino,
            path_bytes,
        )
    ) + REC_SEP


def _xattr_records(path_bytes, is_link):
    """Emit xattr records for one path. Returns b"" when there are none."""
    try:
        names = os.listxattr(path_bytes, follow_symlinks=not is_link)
    except (OSError, AttributeError):
        return b""
    if not names:
        return b""
    out = []
    for n in names:
        try:
            v = os.getxattr(path_bytes, n, follow_symlinks=not is_link)
        except OSError:
            continue
        out.append(
            FLD_SEP.join(
                (
                    b"x",
                    base64.b64encode(os.fsencode(n)),
                    base64.b64encode(v),
                    path_bytes,
                )
            )
            + REC_SEP
        )
    return b"".join(out)


class Scanner(object):
    def __init__(self, opts, writer, skip_dirs):
        self.opts = opts
        self.writer = writer
        self.skip_dirs = skip_dirs
        self.q = queue.Queue()
        self.lock = threading.Lock()
        self.inflight = 0
        self.done_evt = threading.Event()
        self.ndirs = 0
        self.nfiles = 0
        self.nerrs = 0
        self.stop = False

    # -- queue accounting ---------------------------------------------------

    def submit(self, path_bytes, xdev_root):
        with self.lock:
            self.inflight += 1
        self.q.put((path_bytes, xdev_root))

    def _finish_one(self):
        with self.lock:
            self.inflight -= 1
            if self.inflight == 0:
                self.done_evt.set()

    # -- worker -------------------------------------------------------------

    def worker(self):
        while True:
            try:
                item = self.q.get(timeout=0.2)
            except queue.Empty:
                if self.done_evt.is_set() or self.stop:
                    return
                continue
            try:
                self.process(item[0], item[1])
            except Exception as exc:  # never let a worker die
                self._err(item[0], "unhandled: %r" % (exc,))
            finally:
                self.q.task_done()
                self._finish_one()

    def _err(self, path_bytes, msg):
        with self.lock:
            self.nerrs += 1
        self.writer.put(b"", None, [b"%s\t%s\n" % (path_bytes, msg.encode("utf-8", "replace"))])

    def process(self, dpath, xdev_root):
        opts = self.opts
        out = []
        errs = []
        subdirs = []
        already_done = dpath in self.skip_dirs

        try:
            it = os.scandir(os.fsdecode(dpath))
        except OSError as e:
            errs.append(b"%s\topendir: %s\n" % (dpath, os.strerror(e.errno).encode()))
            self.writer.put(b"", None, errs)
            with self.lock:
                self.nerrs += 1
            return

        nfiles = 0
        complete = True
        try:
            for entry in it:
                if self.stop:
                    complete = False
                    break
                epath = os.fsencode(entry.path)

                # A directory that finished in an earlier pass still has to be
                # descended - the done file records which directories
                # completed, not the shape of the tree - but nothing inside it
                # gets recorded again. d_type from the directory stream answers
                # the only question left, which entries are subdirectories, so
                # skip the stat and let --resume off paying for the whole walk
                # a second time.
                if already_done:
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    st, isdir = None, True
                else:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError as e:
                        if e.errno not in (errno.ENOENT, errno.ESTALE):
                            errs.append(
                                b"%s\tstat: %s\n"
                                % (epath, os.strerror(e.errno).encode())
                            )
                        continue
                    isdir = statmod.S_ISDIR(st.st_mode)

                if isdir:
                    pruned = False
                    if opts.xdev and xdev_root is not None:
                        if st is None:  # deferred; only xdev needs it
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                continue
                        pruned = st.st_dev != xdev_root
                    if not pruned:
                        pruned = self._excluded(epath)
                    if pruned:
                        # Record the directory but do not descend into it. A
                        # pruned subtree left out of the manifest altogether
                        # cannot be told apart from one that never existed, so
                        # du could not show where the boundary was. modperms
                        # turns this off: there the manifest is a worklist, and
                        # --exclude promises not to touch the directory either.
                        if not already_done and getattr(opts, "record_pruned",
                                                        True):
                            if st is None:
                                try:
                                    st = entry.stat(follow_symlinks=False)
                                except OSError:
                                    continue
                            out.append(_record(st, epath))
                        continue
                    subdirs.append((epath, st, xdev_root))
                elif not already_done:
                    out.append(_record(st, epath))
                    if opts.xattrs:
                        out.append(
                            _xattr_records(epath, statmod.S_ISLNK(st.st_mode))
                        )
                    nfiles += 1
        except OSError as e:
            errs.append(b"%s\treaddir: %s\n" % (dpath, os.strerror(e.errno).encode()))
            complete = False
        finally:
            try:
                it.close()
            except Exception:
                pass

        # A directory earns its done-file entry only by being read all the way
        # through. Marking a short read complete is what let --resume skip it
        # for good, losing the rest of its entries along with every
        # subdirectory below it that had not been queued yet.
        if not complete and self.stop:
            # Interrupted rather than broken: this directory gets walked again
            # on --resume, so drop the partial listing instead of leaving a
            # fragment for the next pass to append duplicates to. A readdir
            # error is different - the walk carries on and there is no second
            # pass, so what was read is kept.
            out = []
            subdirs = []
            nfiles = 0

        # emit the directory entries themselves
        if not already_done:
            for epath, st, _ in subdirs:
                out.append(_record(st, epath))
                if opts.xattrs:
                    out.append(_xattr_records(epath, False))

        # A directory already in the done file needs no second entry: the set
        # is only ever read back as a membership test, so re-marking every
        # skipped directory grew the file by the size of the walk on each pass.
        # The trim offset is unaffected - a skipped directory writes no records,
        # so it never advances the manifest it would be vouching for.
        mark = dpath if complete and not already_done else None
        self.writer.put(b"".join(out), mark, errs)

        with self.lock:
            self.ndirs += 1
            self.nfiles += nfiles
            self.nerrs += len(errs)

        for epath, st, _ in subdirs:
            self.submit(epath, xdev_root)

    def _excluded(self, path_bytes):
        for pat in self.opts.exclude_b:
            if pat in path_bytes:
                return True
        return False


def load_done(path):
    """Load completed directories, and how much manifest they account for.

    Returns (paths, offset). The offset is how long the manifest was when the
    last surviving done record was written, so everything past it belongs to
    directories that never finished and are about to be walked again. A done
    file from an older fswalk carries no offsets and yields None, which
    suppresses the trim.
    """
    done = set()
    if not path or not os.path.exists(path):
        return done, None
    with open(path, "rb") as fh:
        chunks = [c for c in fh.read().split(REC_SEP) if c]
    if not chunks:
        return done, None
    versioned = chunks[0] == DONE_MAGIC
    if not versioned and chunks[0].count(FLD_SEP) >= NFIELDS - 2:
        # A legacy done file holds bare paths. Ten or more tabs in the first
        # record means this is a manifest, and using it would load every
        # record as a "completed directory" and then append to it.
        sys.stderr.write(
            "%s looks like a manifest, not a done file; refusing to use it\n"
            % path
        )
        sys.exit(2)
    offset = 0
    for chunk in chunks:
        if chunk == DONE_MAGIC:
            continue
        if not versioned:
            done.add(chunk)
            continue
        head, _, rest = chunk.partition(FLD_SEP)
        try:
            off = int(head)
        except ValueError:
            continue  # torn tail record; the trim below covers its records
        done.add(rest)
        if off > offset:
            offset = off
    return done, (offset if versioned else None)


def _trim_manifest(stream, offset, name):
    """Cut a resumed manifest back to the last directory the done file covers.

    Anything past that point was written for directories that never reached the
    done file, so the resumed walk is about to record them again. Leaving the
    fragment in place is what made du double count after a resume.
    """
    try:
        size = os.fstat(stream.fileno()).st_size
    except OSError:
        return
    if offset > size:
        sys.stderr.write(
            "resume: warning - the done file accounts for %d bytes of manifest "
            "but %s holds only %d. Records for directories marked complete "
            "never reached the disk, and --resume will skip those directories. "
            "Rerun without --resume for a complete manifest.\n"
            % (offset, name, size)
        )
        return
    if offset == size:
        return
    try:
        stream.truncate(offset)
    except OSError as e:
        sys.stderr.write(
            "resume: cannot trim %s: %s\n" % (name, os.strerror(e.errno))
        )
        return
    sys.stderr.write(
        "resume: trimmed %d bytes of unfinished tail from %s\n"
        % (size - offset, name)
    )


def positive_jobs(value):
    """argparse type for -j. Zero starts no workers, so the queues fill and
    never drain: the command hangs instead of visibly doing nothing."""
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer, got %r" % value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1, got %d" % n)
    return n


def open_out(path, append):
    if path == "-":
        return sys.stdout.buffer
    mode = "ab" if append else "wb"
    return open(path, mode)


def cmd_scan(opts):
    roots = [os.fsencode(os.path.abspath(p)) for p in opts.paths]
    opts.exclude_b = [os.fsencode(x) for x in (opts.exclude or [])]

    skip = set()
    trim_to = None
    # Every scan written to a real file is resumable by default: the done
    # file is the only record of which directories were read to completion.
    if (not opts.done_file and opts.output != "-"
            and not getattr(opts, "no_done_file", False)):
        opts.done_file = opts.output + ".done"
    if (opts.done_file and opts.output != "-"
            and os.path.abspath(opts.done_file)
            == os.path.abspath(opts.output)):
        sys.stderr.write("--done-file and -o name the same file\n")
        return 2
    if opts.resume:
        if not opts.done_file:
            sys.stderr.write(
                "--resume needs --done-file: without one there is no record of "
                "what finished, so the whole tree would be walked again and "
                "appended to the existing manifest\n"
            )
            return 2
        if not os.path.exists(opts.done_file):
            # Carrying on here would walk the whole tree again and append
            # it to the existing manifest, duplicating every record.
            sys.stderr.write(
                "resume: no done file at %s; cannot tell what finished. "
                "Rerun without --resume.\n" % opts.done_file
            )
            return 2
        skip, trim_to = load_done(opts.done_file)
        if skip:
            sys.stderr.write("resume: skipping %d completed directories\n" % len(skip))
        if skip and trim_to is None:
            sys.stderr.write(
                "resume: done file carries no manifest offsets (written by an "
                "older fswalk); the unfinished tail cannot be trimmed and may "
                "leave duplicate records\n"
            )

    out = open_out(opts.output, append=opts.resume)
    if trim_to is not None:
        if out is sys.stdout.buffer:
            sys.stderr.write(
                "resume: manifest goes to stdout and cannot be trimmed; "
                "duplicate records are possible\n"
            )
        else:
            _trim_manifest(out, trim_to, opts.output)

    # Offsets in the done file are absolute manifest positions, so the writer
    # starts counting from whatever survived the trim.
    try:
        base_off = os.fstat(out.fileno()).st_size
    except OSError:
        base_off = 0

    done_s = None
    done_offsets = True
    if opts.done_file:
        done_s = open(opts.done_file, "ab" if opts.resume else "wb")
        if opts.resume and skip and trim_to is None:
            done_offsets = False  # legacy file; keep its format uniform
        elif os.fstat(done_s.fileno()).st_size == 0:
            done_s.write(DONE_MAGIC + REC_SEP)
    err_s = open(opts.error_file, "ab" if opts.resume else "wb") if opts.error_file else sys.stderr.buffer

    writer = Writer(out, done_s, err_s, base_offset=base_off,
                    done_offsets=done_offsets)
    sc = Scanner(opts, writer, skip)

    t0 = time.time()
    queued = 0
    for r in roots:
        try:
            st = os.lstat(os.fsdecode(r))
        except OSError as e:
            sys.stderr.write("cannot stat %s: %s\n" % (os.fsdecode(r), os.strerror(e.errno)))
            with sc.lock:
                sc.nerrs += 1
            continue
        if r not in skip:
            writer.put(_record(st, r), None, [])
        sc.submit(r, st.st_dev if opts.xdev else None)
        queued += 1

    if not queued:
        # Nothing was ever queued, so the inflight count never rises and so
        # never falls back to zero. The done event that both the workers and
        # the wait below are watching would never fire, and the scan would sit
        # there forever instead of saying it had no roots to walk.
        sc.done_evt.set()
        writer.close()
        sys.stderr.write("no readable roots; nothing scanned\n")
        return 1

    threads = []
    for _ in range(opts.jobs):
        t = threading.Thread(target=sc.worker)
        t.daemon = True
        t.start()
        threads.append(t)

    try:
        last = 0.0
        while not sc.done_evt.wait(0.5):
            if opts.progress and time.time() - last > 2.0:
                last = time.time()
                el = time.time() - t0
                sys.stderr.write(
                    "  %d dirs  %d files  %d errors  %.0f dirs/s\n"
                    % (sc.ndirs, sc.nfiles, sc.nerrs, sc.ndirs / el if el else 0)
                )
    except KeyboardInterrupt:
        sc.stop = True
        sys.stderr.write("\ninterrupted - flushing; rerun with --resume to continue\n")

    for t in threads:
        t.join(timeout=5)
    writer.close()

    el = time.time() - t0
    sys.stderr.write(
        "scanned %d dirs, %d files, %d errors in %.1fs (%.0f dirs/s)\n"
        % (sc.ndirs, sc.nfiles, sc.nerrs, el, sc.ndirs / el if el else 0)
    )
    return 1 if sc.nerrs and opts.strict else 0


# --------------------------------------------------------------------------
# manifest reading
# --------------------------------------------------------------------------


def _parse(rec):
    """Parse one raw record into a Rec or XRec. Returns None if unparseable."""
    if rec[:2] == b"x\t":
        f = rec.split(FLD_SEP, XFIELDS - 1)
        if len(f) != XFIELDS:
            return None
        try:
            return XRec(base64.b64decode(f[1]), base64.b64decode(f[2]), f[3])
        except Exception:
            return None
    f = rec.split(FLD_SEP, NFIELDS - 1)
    if len(f) == NFIELDS - 1:
        # v1 manifest: no atime column
        f = f[:8] + [b"0"] + f[8:]
    elif len(f) != NFIELDS:
        return None
    try:
        return Rec(
            f[0], int(f[1]), int(f[2]), int(f[3], 8), int(f[4]), int(f[5]),
            int(f[6]), int(f[7]), int(f[8]), int(f[9]), int(f[10]), f[11],
        )
    except ValueError:
        return None


class ManifestStats(object):
    """Tally of what read_manifest could not use.

    A record that will not parse used to be dropped without a word, so a
    truncated or corrupted manifest produced smaller numbers that looked no
    different from correct ones. Every drop is counted here and reported.
    """

    def __init__(self):
        self.records = 0
        self.malformed = 0
        self.truncated = 0
        self.unreadable = 0
        self.first_bad = None

    @property
    def dropped(self):
        return self.malformed + self.truncated + self.unreadable

    def note_bad(self, rec, truncated=False):
        if truncated:
            self.truncated += 1
        else:
            self.malformed += 1
        if self.first_bad is None:
            self.first_bad = rec[:120]

    def report(self):
        """Warn about anything dropped. Returns the number of dropped records."""
        if not self.dropped:
            return 0
        if not self.malformed and not self.truncated:
            return self.dropped  # unreadable files already said so
        bits = []
        if self.malformed:
            bits.append("%d malformed" % self.malformed)
        if self.truncated:
            bits.append("%d cut off at end of file" % self.truncated)
        sys.stderr.write(
            "warning: skipped %d unreadable manifest record%s (%s) out of %d; "
            "results below are incomplete\n"
            % (self.dropped, "" if self.dropped == 1 else "s",
               ", ".join(bits), self.records + self.dropped)
        )
        sys.stderr.write("  first bad record: %r\n" % (self.first_bad,))
        return self.dropped


def read_manifest(paths, want_xattrs=False, stats=None):
    """Yield Rec (and XRec if want_xattrs) for every record in the manifest.

    Records that will not parse are counted in stats rather than vanishing;
    pass a ManifestStats and call its report() once this is exhausted.
    """
    if stats is None:
        stats = ManifestStats()
    for p in paths:
        if p == "-":
            fh = sys.stdin.buffer
        else:
            try:
                fh = open(p, "rb")
            except OSError as e:
                sys.stderr.write(
                    "cannot read manifest %s: %s\n" % (p, os.strerror(e.errno))
                )
                stats.unreadable += 1
                continue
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
                    if not rec:
                        continue
                    r = _parse(rec)
                    if r is None:
                        stats.note_bad(rec)
                        continue
                    stats.records += 1
                    if isinstance(r, XRec) and not want_xattrs:
                        continue
                    yield r
            if pending.strip():
                # No trailing separator, so the file stops mid-record. Such a
                # tail can still parse - the path is the last field, so a cut
                # one is simply shorter - which makes it a wrong path rather
                # than an obvious error. Never hand it out.
                stats.note_bad(pending, truncated=True)
        finally:
            if fh is not sys.stdin.buffer:
                fh.close()


def human(n):
    n = float(n)
    for unit in ("B", "K", "M", "G", "T", "P"):
        if abs(n) < 1024.0 or unit == "P":
            if unit == "B":
                return "%d%s" % (n, unit)
            return "%.1f%s" % (n, unit)
        n /= 1024.0


def _uid_namer():
    """uid -> name, tolerating accounts that no longer exist."""
    import pwd
    cache = {}

    def name(uid):
        if uid not in cache:
            try:
                cache[uid] = pwd.getpwuid(uid).pw_name
            except (KeyError, OSError):
                cache[uid] = "<ORPHANED>"
        return cache[uid]

    return name


def _size(n, human_readable):
    return (human(n) if human_readable else str(n)).encode()


def _du_by_user(opts):
    """Per-user totals, either one line each or a full directory breakdown."""
    stats = ManifestStats()
    seen_inodes = set() if not opts.count_links else None
    alldirs = set()
    own = {}   # uid -> {dir: [alloc, apparent, files]}
    tot = {}   # uid -> [alloc, apparent, files]

    def bump(table, key, alloc, app, cnt):
        e = table.get(key)
        if e is None:
            table[key] = [alloc, app, cnt]
        else:
            e[0] += alloc
            e[1] += app
            e[2] += cnt

    for r in read_manifest(opts.manifest, stats=stats):
        if r.typ == b"d":
            # The skeleton is collected for every directory regardless of who
            # owns it, so each user's totals can roll up through directories
            # belonging to somebody else.
            alldirs.add(r.path)
        if opts.user is not None and r.uid != opts.user:
            continue
        if r.typ == b"d":
            bump(tot, r.uid, r.blocks, 0, 0)
            if opts.by_user_dirs:
                bump(own.setdefault(r.uid, {}), r.path, r.blocks, 0, 0)
            continue
        if seen_inodes is not None and r.nlink > 1:
            key = (r.dev, r.ino)
            if key in seen_inodes:
                continue
            seen_inodes.add(key)
        bump(tot, r.uid, r.blocks, r.size, 1)
        if opts.by_user_dirs:
            bump(own.setdefault(r.uid, {}), os.path.dirname(r.path),
                 r.blocks, r.size, 1)

    dropped = stats.report()
    name_of = _uid_namer()
    outb = sys.stdout.buffer
    order = sorted(tot, key=lambda u: (-tot[u][0], name_of(u)))

    if not opts.by_user_dirs:
        for uid in order:
            alloc, app, cnt = tot[uid]
            if alloc < opts.min_size:
                continue
            outb.write(b"%s\t%d\t%s\t%s\t%d\n" % (
                os.fsencode(name_of(uid)), uid,
                _size(alloc, opts.human), _size(app, opts.human), cnt))
        outb.flush()
        return 1 if dropped else 0

    roots = [d for d in alldirs if os.path.dirname(d) not in alldirs]
    base_depth = min((d.count(b"/") for d in roots), default=0)
    deep_first = sorted(alldirs, key=lambda p: p.count(b"/"), reverse=True)
    rows_out = 0

    for uid in order:
        mine = own.get(uid, {})
        sub = dict((d, list(e)) for d, e in mine.items())
        # Pull in the ancestors of everything this user touches, so the rollup
        # below has an unbroken chain up to the root even where the
        # intervening directories hold nothing of theirs.
        for d in list(sub):
            p = os.path.dirname(d)
            while p in alldirs and p not in sub:
                sub[p] = [0, 0, 0]
                p = os.path.dirname(p)
        for d in deep_first:
            e = sub.get(d)
            if e is None:
                continue
            p = os.path.dirname(d)
            if p == d:
                continue
            pe = sub.get(p)
            if pe is None:
                continue
            pe[0] += e[0]
            pe[1] += e[1]
            pe[2] += e[2]

        uname = os.fsencode(name_of(uid))
        rows = []
        for d in alldirs:
            alloc, app, cnt = sub.get(d, (0, 0, 0))
            if alloc < opts.min_size:
                continue
            if opts.depth is not None and d.count(b"/") - base_depth > opts.depth:
                continue
            rows.append((-alloc, d, app, cnt, mine.get(d, (0, 0, 0))[2]))
        rows.sort()
        for negalloc, d, app, cnt, owncnt in rows:
            outb.write(b"%s\t%d\t%s\t%s\t%d\t%d\t%s\n" % (
                uname, uid, _size(-negalloc, opts.human),
                _size(app, opts.human), cnt, owncnt, d))
        rows_out += len(rows)

    outb.flush()
    sys.stderr.write("%d users across %d directories, %d rows\n"
                     % (len(order), len(alldirs), rows_out))
    return 1 if dropped else 0


def cmd_du(opts):
    if opts.by_user or opts.by_user_dirs:
        return _du_by_user(opts)
    own_alloc = {}
    own_app = {}
    own_cnt = {}
    seen_inodes = set() if not opts.count_links else None
    stats = ManifestStats()

    for r in read_manifest(opts.manifest, stats=stats):
        uid, blocks, size, path, nlink = r.uid, r.blocks, r.size, r.path, r.nlink
        wanted = opts.user is None or uid == opts.user
        if r.typ == b"d":
            # Every directory joins the skeleton even when the filter excludes
            # its owner. Only its own blocks are conditional. Dropping the
            # record outright left a hole that the rollup below stops at, so
            # --user never reached a total for the tree - only for whichever
            # directories happened to hold matching files directly.
            own_alloc[path] = own_alloc.get(path, 0) + (blocks if wanted else 0)
            own_app.setdefault(path, 0)  # GNU du excludes dir st_size from apparent
            own_cnt.setdefault(path, 0)
            continue
        if not wanted:
            continue
        if seen_inodes is not None and nlink > 1:
            key = (r.dev, r.ino)
            if key in seen_inodes:
                continue
            seen_inodes.add(key)
        d = os.path.dirname(path)
        own_alloc[d] = own_alloc.get(d, 0) + blocks
        own_app[d] = own_app.get(d, 0) + size
        own_cnt[d] = own_cnt.get(d, 0) + 1

    # roll up: deepest first so parents accumulate finished children
    dirs = sorted(own_alloc.keys(), key=lambda p: p.count(b"/"), reverse=True)
    sub_alloc = dict((d, own_alloc.get(d, 0)) for d in dirs)
    sub_app = dict((d, own_app.get(d, 0)) for d in dirs)
    sub_cnt = dict((d, own_cnt.get(d, 0)) for d in dirs)

    for d in dirs:
        parent = os.path.dirname(d)
        if parent == d or parent not in sub_alloc:
            continue
        sub_alloc[parent] += sub_alloc[d]
        sub_app[parent] += sub_app[d]
        sub_cnt[parent] += sub_cnt[d]

    dropped = stats.report()

    roots = [d for d in sub_alloc if os.path.dirname(d) not in sub_alloc]
    base_depth = min((d.count(b"/") for d in roots), default=0)

    rows = []
    for d in sub_alloc:
        depth = d.count(b"/") - base_depth
        if opts.depth is not None and depth > opts.depth:
            continue
        if sub_alloc[d] < opts.min_size:
            continue
        rows.append((sub_alloc[d], sub_app[d], sub_cnt[d], own_cnt.get(d, 0), d))

    if opts.sort:
        rows.sort(reverse=True)
    else:
        rows.sort(key=lambda r: r[4])

    outb = sys.stdout.buffer
    for alloc, app, cnt, ocnt, d in rows:
        if opts.human:
            a, p = human(alloc), human(app)
        else:
            a, p = str(alloc), str(app)
        outb.write(
            b"%s\t%s\t%d\t%d\t%s\n"
            % (a.encode(), p.encode(), cnt, ocnt, d)
        )
    outb.flush()
    return 1 if dropped else 0


def cmd_ids(opts):
    import grp
    import pwd

    u_alloc = {}
    u_cnt = {}
    g_alloc = {}
    g_cnt = {}
    stats = ManifestStats()
    for r in read_manifest(opts.manifest, stats=stats):
        uid, gid, blocks = r.uid, r.gid, r.blocks
        u_alloc[uid] = u_alloc.get(uid, 0) + blocks
        u_cnt[uid] = u_cnt.get(uid, 0) + 1
        g_alloc[gid] = g_alloc.get(gid, 0) + blocks
        g_cnt[gid] = g_cnt.get(gid, 0) + 1

    def emit(label, alloc, cnt, resolve):
        print("%s" % label)
        print("%-12s %-24s %14s %14s" % ("ID", "NAME", "SIZE", "COUNT"))
        orphan_bytes = 0
        orphan_n = 0
        for i in sorted(alloc, key=lambda k: alloc[k], reverse=True):
            try:
                name = resolve(i)
            except (KeyError, OSError):
                name = "<ORPHANED>"
                orphan_bytes += alloc[i]
                orphan_n += cnt[i]
            print("%-12d %-24s %14s %14d" % (i, name, human(alloc[i]), cnt[i]))
        if orphan_n:
            print("  -> %d entries, %s under IDs with no entry"
                  % (orphan_n, human(orphan_bytes)))
        print("")

    dropped = stats.report()
    emit("USERS", u_alloc, u_cnt, lambda i: pwd.getpwuid(i).pw_name)
    emit("GROUPS", g_alloc, g_cnt, lambda i: grp.getgrgid(i).gr_name)
    return 1 if dropped else 0


ACL_TAGS = {
    0x01: "user",
    0x02: "user",
    0x04: "group",
    0x08: "group",
    0x10: "mask",
    0x20: "other",
}
ACL_NAMED = (0x02, 0x08)  # tags that carry a uid/gid


def decode_acl(blob):
    """Decode a system.posix_acl_* value into getfacl-style text.

    Returns None if the blob is not a POSIX ACL we recognise.
    """
    if len(blob) < 4 or (len(blob) - 4) % 8:
        return None
    (version,) = struct.unpack("<I", blob[:4])
    if version != 2:
        return None
    out = []
    for off in range(4, len(blob), 8):
        tag, perm, eid = struct.unpack("<HHI", blob[off:off + 8])
        name = ACL_TAGS.get(tag)
        if name is None:
            return None
        who = ""
        if tag in ACL_NAMED and eid != 0xFFFFFFFF:
            who = str(eid)
        bits = "%s%s%s" % (
            "r" if perm & 4 else "-",
            "w" if perm & 2 else "-",
            "x" if perm & 1 else "-",
        )
        out.append("%s:%s:%s" % (name, who, bits))
    return ",".join(out)


def _fmt_value(name, value, force_b64):
    if force_b64:
        return "b64:" + base64.b64encode(value).decode("ascii")
    if name.startswith(b"system.posix_acl"):
        acl = decode_acl(value)
        if acl is not None:
            return acl
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        return "b64:" + base64.b64encode(value).decode("ascii")
    if text and all(c == "\t" or c >= " " for c in text):
        return text
    return "b64:" + base64.b64encode(value).decode("ascii")


def cmd_xattrs(opts):
    name_f = os.fsencode(opts.name) if opts.name else None
    path_f = os.fsencode(opts.path) if opts.path else None

    counts = {}
    paths_seen = set()
    outb = sys.stdout.buffer
    n = 0

    stats = ManifestStats()
    for r in read_manifest(opts.manifest, want_xattrs=True, stats=stats):
        if not isinstance(r, XRec):
            continue
        if name_f is not None and name_f not in r.name:
            continue
        if path_f is not None and path_f not in r.path:
            continue
        n += 1
        if opts.summary:
            key = r.name
            counts[key] = counts.get(key, 0) + 1
            paths_seen.add(r.path)
            continue
        if opts.files_only:
            if r.path in paths_seen:
                continue
            paths_seen.add(r.path)
            outb.write(r.path + b"\n")
            continue
        outb.write(
            b"%s\t%s\t%s\n"
            % (r.path, r.name, _fmt_value(r.name, r.value, opts.base64).encode("utf-8", "replace"))
        )

    if opts.summary:
        print("%-40s %12s" % ("ATTRIBUTE", "FILES"))
        for k in sorted(counts, key=lambda k: counts[k], reverse=True):
            print("%-40s %12d" % (os.fsdecode(k), counts[k]))
        print("")
        print("%d attributes across %d paths" % (n, len(paths_seen)))
    elif n == 0:
        sys.stderr.write(
            "no extended attributes in manifest "
            "(was it scanned with --xattrs?)\n"
        )
    outb.flush()
    return 1 if stats.report() else 0


# --------------------------------------------------------------------------
# mode and owner specifications
# --------------------------------------------------------------------------

_WHO_MASK = {"u": 0o4700, "g": 0o2070, "o": 0o1007, "a": 0o7777}


class ModeSpec(object):
    """An octal or chmod-style symbolic mode specification."""

    def __init__(self, spec):
        self.spec = spec
        self.octal = None
        self.clauses = []
        t = spec.strip()
        if re.match(r"^[0-7]{1,4}$", t):
            self.octal = int(t, 8)
            return
        for clause in t.split(","):
            m = re.match(r"^([ugoa]*)([-+=])([rwxXst]*|[ugo])$", clause.strip())
            if not m:
                raise ValueError("bad mode clause %r in %r" % (clause, spec))
            who, op, perms = m.groups()
            if not who:
                # chmod reads a bare "+w" as "a+w, minus the invoking shell's
                # umask". Honouring that would make a tree-wide run depend on
                # ambient state that is nowhere in the command line; ignoring
                # it would quietly grant more than chmod does. Ask instead.
                c = clause.strip()
                raise ValueError(
                    "mode clause %r needs an explicit u, g, o or a. To chmod a "
                    "bare %r means \"everyone, less the invoking shell's "
                    "umask\", so the result would depend on where it was run "
                    "from. Write a%s to mean everyone." % (c, c, c)
                )
            self.clauses.append((who, op, perms))
        if not self.clauses:
            raise ValueError("empty mode specification %r" % spec)

    def apply(self, cur, is_dir):
        if self.octal is not None:
            return self.octal
        mode = cur
        for who, op, perms in self.clauses:
            wmask = 0
            for w in who:
                wmask |= _WHO_MASK[w]

            whos = "ugo" if "a" in who else who
            shifts = {"u": 6, "g": 3, "o": 0}
            bits = 0

            if perms in ("u", "g", "o"):
                base = (cur >> shifts[perms]) & 0o7
                for w in whos:
                    bits |= base << shifts[w]
            else:
                for w in whos:
                    sh = shifts[w]
                    for ch in perms:
                        if ch == "r":
                            bits |= 0o4 << sh
                        elif ch == "w":
                            bits |= 0o2 << sh
                        elif ch == "x":
                            bits |= 0o1 << sh
                        elif ch == "X":
                            # directories always; files only if already executable
                            if is_dir or (cur & 0o111):
                                bits |= 0o1 << sh
                        elif ch == "s":
                            if w == "u":
                                bits |= 0o4000
                            elif w == "g":
                                bits |= 0o2000
                        elif ch == "t":
                            # POSIX and GNU attach the sticky bit to "o", so
                            # u+t and g+t are no-ops. Setting it for any who
                            # made --mode u+t sticky an entire tree, and
                            # --mode u-t strip it off directories that wanted
                            # it. "a" has already expanded to ugo by here.
                            if w == "o":
                                bits |= 0o1000

            if op == "+":
                mode |= bits
            elif op == "-":
                mode &= ~bits
            else:
                clear = wmask
                # POSIX/GNU chmod: on directories, "=" leaves the setuid and
                # setgid bits alone unless s is named explicitly.
                if is_dir and "s" not in perms:
                    clear &= ~0o6000
                mode = (mode & ~clear) | (bits & wmask)
        return mode & 0o7777


class UmaskSpec(object):
    """Clear the given bits from whatever mode a file already has."""

    def __init__(self, spec):
        if not re.match(r"^[0-7]{1,4}$", spec.strip()):
            raise ValueError("umask must be octal, got %r" % spec)
        self.spec = spec
        self.mask = int(spec, 8)
        self.octal = None  # not a fixed mode, so the octal guard skips it

    def apply(self, cur, is_dir):
        return cur & ~self.mask & 0o7777


def parse_owner(spec):
    """Parse user, user:group, :group, uid:gid. Returns (uid or None, gid or None)."""
    import grp
    import pwd

    if ":" in spec:
        ustr, gstr = spec.split(":", 1)
    else:
        ustr, gstr = spec, None

    uid = gid = None
    if ustr:
        try:
            uid = int(ustr)
        except ValueError:
            try:
                pw = pwd.getpwnam(ustr)
            except KeyError:
                raise ValueError("no such user: %s" % ustr)
            uid = pw.pw_uid
            if gstr == "":  # "user:" means the user's primary group, as chown does
                gid = pw.pw_gid
    if gstr:
        try:
            gid = int(gstr)
        except ValueError:
            try:
                gid = grp.getgrnam(gstr).gr_gid
            except KeyError:
                raise ValueError("no such group: %s" % gstr)
    if uid is None and gid is None:
        raise ValueError("owner specification %r selects nothing" % spec)
    return uid, gid


def _strips_traversal(spec):
    """True when a mode spec takes execute off a directory whatever it holds.

    The octal guard only sees a fixed mode, but --mode a-x and --umask 111
    orphan a subtree just as completely. Try the spec against a spread of
    directory modes and report only when every one of them comes back with no
    execute bit at all: if some survive, the outcome depends on the directory
    and refusing would be a false alarm.
    """
    for cur in (0o755, 0o775, 0o750, 0o700, 0o2775, 0o1777):
        if spec.apply(cur, True) & 0o111:
            return False
    return True


def cmd_modperms(opts):
    if not (opts.owner_spec or opts.mode or opts.file_mode or opts.dir_mode or opts.umask):
        sys.stderr.write("nothing to do: give --owner, --mode, --file-mode, "
                         "--dir-mode or --umask\n")
        return 2

    try:
        new_uid = new_gid = None
        if opts.owner_spec:
            new_uid, new_gid = parse_owner(opts.owner_spec)
        if opts.umask:
            fmode = dmode = UmaskSpec(opts.umask)
        else:
            fmode = dmode = ModeSpec(opts.mode) if opts.mode else None
        if opts.file_mode:
            fmode = ModeSpec(opts.file_mode)
        if opts.dir_mode:
            dmode = ModeSpec(opts.dir_mode)
    except ValueError as e:
        sys.stderr.write("error: %s\n" % e)
        return 2

    # The guard belongs on whatever is actually going to land on directories.
    # Testing fmode, and requiring that it still be the same object as dmode,
    # let "--mode 0600 --file-mode 0644" straight through: --file-mode rebinds
    # fmode and leaves dmode holding the very octal the guard exists to catch.
    # An explicit --dir-mode is left alone - naming directories is the
    # documented way to say you meant it - and so is a --type that excludes
    # directories, which the old test refused even though nothing would change.
    touches_dirs = opts.type in (None, "d")
    if (dmode is not None and dmode.octal is not None and not opts.dir_mode
            and touches_dirs and not (dmode.octal & 0o111)):
        sys.stderr.write(
            "refusing to apply octal mode %04o to directories: it would remove\n"
            "traversal permission and orphan the subtree. Use --file-mode for files\n"
            "and --dir-mode for directories, or a symbolic mode using X (e.g. a+rX).\n"
            % dmode.octal
        )
        return 2

    if (dmode is not None and dmode.octal is None and not opts.dir_mode
            and touches_dirs and _strips_traversal(dmode)):
        sys.stderr.write(
            "refusing to apply %r to directories: it takes traversal permission\n"
            "off every one of them and orphans the subtree. Use --dir-mode if you\n"
            "mean it, or X instead of x so only directories keep execute (a+rX).\n"
            % dmode.spec
        )
        return 2

    # Phase 1: walk, recording the current state so the change is reversible.
    backup = opts.backup
    if backup is None and not opts.no_backup:
        backup = "fswalk-preimage-%d.mf" % int(time.time())

    tmpdir = None
    if backup:
        sys.stderr.write("recording current state to %s\n" % backup)
    else:
        sys.stderr.write("warning: --no-backup; this change will not be reversible\n")
        if opts.temp_manifest:
            backup = opts.temp_manifest
        else:
            # The apply phase reads back what the walk wrote, so there has to
            # be a file somewhere even with --no-backup. A private 0700
            # directory cannot be traversed by anyone else, so nothing in it
            # can be redirected, read, or left behind for someone to find.
            tmpdir = tempfile.mkdtemp(prefix="fswalk-modperms-")
            backup = os.path.join(tmpdir, "preimage.mf")

    if backup == "-":
        sys.stderr.write("--backup needs a real file; the apply phase reads "
                         "it back\n")
        return 2
    try:
        _create_preimage(backup)
    except ValueError as e:
        sys.stderr.write("error: %s\n" % e)
        return 2

    try:
        return _modperms_apply(opts, backup, fmode, dmode, new_uid, new_gid)
    finally:
        if tmpdir is not None:
            for victim, remove in ((backup, os.unlink), (tmpdir, os.rmdir)):
                try:
                    remove(victim)
                except OSError:
                    pass


def _modperms_apply(opts, backup, fmode, dmode, new_uid, new_gid):
    scan_opts = argparse.Namespace(
        paths=opts.paths, output=backup, jobs=opts.jobs, exclude=opts.exclude,
        exclude_b=[], xdev=opts.xdev, xattrs=False, done_file=None,
        error_file=None, resume=False, progress=opts.progress, strict=False,
        # The pre-image doubles as the worklist for the change, so a pruned
        # directory must stay out of it entirely - recording the boundary the
        # way scan does would mean --exclude still altered that directory.
        record_pruned=False,
    )
    rc = cmd_scan(scan_opts)
    if rc:
        return rc

    # Phase 2: compute targets and apply, deepest-first.
    apply_opts = argparse.Namespace(
        manifest=[backup], jobs=opts.jobs, old_root=None, new_root=None,
        owner=bool(opts.owner_spec), mode=(fmode is not None or dmode is not None),
        times=False, xattrs=False, report_missing=False, subtrees=[],
        strict_missing=False, dry_run=opts.dry_run, verbose=opts.verbose,
    )

    def transform(r):
        is_dir = r.typ == b"d"
        uid = new_uid if new_uid is not None else r.uid
        gid = new_gid if new_gid is not None else r.gid
        spec = dmode if is_dir else fmode
        mode = spec.apply(r.mode, is_dir) if spec is not None else r.mode
        return r._replace(uid=uid, gid=gid, mode=mode)

    return _run_apply(apply_opts, dry=opts.dry_run, transform=transform,
                      type_filter=opts.type)


_PROC_FD = "/proc/self/fd"
_CAN_PIN_CHMOD = hasattr(os, "O_PATH") and os.path.isdir(_PROC_FD)


def _chmod_pinned(path, mode, st):
    """chmod the exact inode st describes, leaving no symlink window.

    Between the lstat that decided this was not a symlink and the chmod
    itself, the entry can still be swapped for one. Linux has no lchmod, but
    an O_PATH descriptor opened O_NOFOLLOW pins a single inode and chmod
    through /proc/self/fd reaches it, which is the workaround open(2)
    documents. Note that O_PATH *opens* a symlink rather than refusing it, so
    the fstat below is what actually rejects one, not O_NOFOLLOW.

    Raises OSError(ESTALE) when the path no longer refers to the inode that
    was inspected: the entry changed underneath us and the recorded mode does
    not describe whatever is there now.
    """
    if not _CAN_PIN_CHMOD:
        os.chmod(path, mode)
        return
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        cur = os.fstat(fd)
        if (statmod.S_ISLNK(cur.st_mode)
                or cur.st_dev != st.st_dev or cur.st_ino != st.st_ino):
            raise OSError(errno.ESTALE, "entry replaced since it was checked")
        os.chmod("%s/%d" % (_PROC_FD, fd), mode)
    finally:
        os.close(fd)


def _create_preimage(path):
    """Create the pre-change manifest, refusing to follow a symlink or to
    overwrite something already there.

    modperms is the one subcommand normally run as root, so both the old fixed
    /tmp name and an auto-named file in a world-writable cwd could be
    pre-created as a symlink by another user and quietly point this at a file
    of their choosing. O_EXCL and O_NOFOLLOW take that away. Refusing an
    existing file also stops a second run from destroying the first run's
    preimage, and 0600 keeps a full inventory of the tree from being world
    readable.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as e:
        if e.errno == errno.EEXIST:
            # O_EXCL reports EEXIST for a symlink too, wherever it points, so
            # look before blaming the user for a file that is really a trap.
            try:
                link = statmod.S_ISLNK(os.lstat(path).st_mode)
            except OSError:
                link = False
            if link:
                raise ValueError(
                    "%s is a symlink; refusing to write the preimage through "
                    "it" % path
                )
            raise ValueError(
                "%s already exists; move it aside or name another with "
                "--backup" % path
            )
        raise ValueError("cannot create %s: %s" % (path, os.strerror(e.errno)))
    os.close(fd)


def _remap(path, old, new):
    if old is None:
        return path
    if path == old:
        return new
    if path.startswith(old + b"/"):
        return new + path[len(old):]
    return None


class Applier(object):
    """Applies attributes from manifest records to the live filesystem."""

    def __init__(self, opts):
        self.opts = opts
        self.changed = 0
        self.missing = 0
        self.failed = 0
        self.checked = 0
        self.out_of_scope = 0
        self.mismatched = 0
        self.x_checked = 0
        self.x_changed = 0
        self.x_missing = 0
        self.lock = threading.Lock()

    def in_scope(self, path):
        subs = self.opts.subtrees
        if not subs:
            return True
        for base in subs:
            if path == base or path.startswith(base + b"/"):
                return True
        return False

    def apply(self, r, dry):
        # Scope is judged against the manifest path, before any --root rewrite,
        # so you select using the paths as they were scanned.
        if not self.in_scope(r.path):
            with self.lock:
                self.out_of_scope += 1
            return
        path = _remap(r.path, self.opts.old_root, self.opts.new_root)
        if path is None:
            with self.lock:
                self.out_of_scope += 1
            return
        try:
            st = os.lstat(path)
        except OSError as e:
            with self.lock:
                if e.errno == errno.ENOENT:
                    self.missing += 1
                    if self.opts.report_missing:
                        sys.stderr.write("missing\t%s\n" % os.fsdecode(path))
                else:
                    self.failed += 1
                    sys.stderr.write(
                        "lstat\t%s\t%s\n" % (os.fsdecode(path), os.strerror(e.errno))
                    )
            return

        # What is on disk has to be what the manifest describes. A recorded
        # file that is now a directory would have the file's mode applied and
        # lose its traversal bit; one that is now a symlink was the
        # chmod-through-a-link hole. Ownership and timestamps belong to the
        # old entry just as much as the mode does, so the record is skipped
        # whole rather than partly applied to a different object.
        disk_typ = _typechar(st.st_mode)
        if disk_typ != r.typ:
            with self.lock:
                self.mismatched += 1
                if self.opts.verbose or dry:
                    self._say(path, b"type %s in manifest, %s on disk; skipped"
                              % (r.typ, disk_typ))
            return
        is_link = r.typ == b"l"

        diffs = []

        if self.opts.owner and (st.st_uid != r.uid or st.st_gid != r.gid):
            diffs.append("owner %d:%d -> %d:%d" % (st.st_uid, st.st_gid, r.uid, r.gid))
            if not dry:
                try:
                    os.chown(path, r.uid, r.gid, follow_symlinks=False)
                except OSError as e:
                    self._fail(path, "chown", e)
                    return

        # Linux has no lchmod; symlink mode bits are meaningless
        if self.opts.mode and not is_link and statmod.S_IMODE(st.st_mode) != r.mode:
            diffs.append("mode %04o -> %04o" % (statmod.S_IMODE(st.st_mode), r.mode))
            if not dry:
                try:
                    _chmod_pinned(path, r.mode, st)
                except OSError as e:
                    self._fail(path, "chmod", e)
                    return

        if self.opts.times and r.mtime and st.st_mtime_ns != r.mtime:
            diffs.append("mtime")
            if not dry:
                try:
                    os.utime(
                        path,
                        ns=(r.atime or r.mtime, r.mtime),
                        follow_symlinks=False,
                    )
                except (OSError, NotImplementedError) as e:
                    self._fail(path, "utime", e)
                    return

        with self.lock:
            self.checked += 1
            if diffs:
                self.changed += 1
                if self.opts.verbose or dry:
                    self._say(path, "; ".join(diffs).encode())

    def apply_xattr(self, x, dry):
        if not self.in_scope(x.path):
            return
        path = _remap(x.path, self.opts.old_root, self.opts.new_root)
        if path is None:
            return

        # A dry run used to return right here, which is what let
        # "verify --xattrs" accept the flag and then check nothing at all.
        # Read what is on disk and report the difference; only the write below
        # is what a dry run skips.
        try:
            cur = os.getxattr(path, x.name, follow_symlinks=False)
        except OSError as e:
            if e.errno == errno.ENOENT:
                return  # the path itself is gone; apply() has counted that
            if e.errno not in (errno.ENODATA, errno.EOPNOTSUPP):
                self._fail(path, "getxattr", e)
                return
            cur = None

        with self.lock:
            self.x_checked += 1
            if cur == x.value:
                return
            if cur is None:
                self.x_missing += 1
            else:
                self.x_changed += 1
            if self.opts.verbose or dry:
                self._say(path, b"xattr %s %s"
                          % (x.name, b"missing" if cur is None else b"differs"))

        if dry:
            return
        try:
            os.setxattr(path, x.name, x.value, follow_symlinks=False)
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.EOPNOTSUPP):
                self._fail(path, "setxattr", e)

    def _say(self, path, msg):
        """Report one path on stdout. Caller holds self.lock.

        The path goes out as the raw bytes it was scanned as. Decoding it for
        the text layer raised UnicodeEncodeError on a name that is not valid
        UTF-8 whenever stdout was strict, which is the default under an
        ordinary UTF-8 locale: the line vanished for a file, and for a
        directory the exception escaped the main-thread loop and abandoned
        the run with every shallower directory and every xattr untouched.
        """
        out = sys.stdout.buffer
        out.write(path + b"\t" + msg + b"\n")
        if sys.stdout.line_buffering:
            out.flush()  # keep -v live on a terminal, as the text layer did

    def _fail(self, path, op, e):
        with self.lock:
            self.failed += 1
            sys.stderr.write(
                "%s\t%s\t%s\n" % (op, os.fsdecode(path), os.strerror(e.errno))
            )


def _run_apply(opts, dry, transform=None, type_filter=None):
    if opts.mode and not dry and not _CAN_PIN_CHMOD:
        sys.stderr.write(
            "warning: no O_PATH or /proc here, so chmod cannot pin the inode "
            "it inspected; a path swapped for a symlink at the wrong moment "
            "could still be followed\n"
        )
    app = Applier(opts)
    dirs = []
    xattrs = []

    pool = queue.Queue(maxsize=4096)

    def worker():
        while True:
            item = pool.get()
            if item is None:
                pool.task_done()
                return
            try:
                app.apply(item, dry)
            except Exception as exc:
                sys.stderr.write("worker error: %r\n" % (exc,))
            pool.task_done()

    threads = []
    for _ in range(opts.jobs):
        t = threading.Thread(target=worker)
        t.daemon = True
        t.start()
        threads.append(t)

    # Files stream through immediately; only directories need ordering, and
    # there are far fewer of them, so buffering just those bounds memory.
    tf = os.fsencode(type_filter) if type_filter else None
    stats = ManifestStats()
    for r in read_manifest(opts.manifest, want_xattrs=opts.xattrs, stats=stats):
        if isinstance(r, XRec):
            if opts.xattrs:
                xattrs.append(r)
            continue
        if tf is not None and r.typ != tf:
            continue
        if transform is not None:
            r = transform(r)
        if r.typ == b"d":
            dirs.append(r)
        else:
            pool.put(r)

    dropped = stats.report()

    pool.join()
    for _ in threads:
        pool.put(None)
    for t in threads:
        t.join(timeout=5)

    # Deepest first, so a restrictive parent mode is never applied before its
    # children have been touched.
    dirs.sort(key=lambda r: r.path.count(b"/"), reverse=True)
    for r in dirs:
        app.apply(r, dry)

    for x in xattrs:
        app.apply_xattr(x, dry)

    verb = "would change" if dry else "changed"
    scope = ""
    if app.out_of_scope:
        scope = ", %d outside scope" % app.out_of_scope
    if app.mismatched:
        scope += ", %d type mismatch" % app.mismatched
    sys.stderr.write(
        "%d entries checked, %s %d, %d missing%s, %d failed\n"
        % (app.checked, verb, app.changed, app.missing, scope, app.failed)
    )
    if app.x_checked:
        sys.stderr.write(
            "%d xattrs checked, %s %d, %d missing\n"
            % (app.x_checked, verb, app.x_changed, app.x_missing)
        )
    if app.checked == 0 and app.missing == 0 and app.out_of_scope:
        sys.stderr.write(
            "warning: every manifest entry was filtered out - check --root/--subtree\n"
        )
    rc = 0
    if app.failed or dropped:
        rc = 1
    # For verify, drift is the whole finding, so it has to reach the exit
    # status or the command is useless as an acceptance test. For restore a
    # pending change is the point of running it, so it stays a success.
    drifted = (app.changed or app.x_changed or app.x_missing
               or app.mismatched)
    if drifted and getattr(opts, "drift_is_error", False):
        rc = 1
    if app.missing and getattr(opts, "strict_missing", False):
        rc = 1
    return rc


def cmd_restore(opts):
    if os.geteuid() != 0 and opts.owner:
        sys.stderr.write(
            "warning: not running as root; chown will fail for files you do not own\n"
        )
    return _run_apply(opts, dry=opts.dry_run)


def cmd_verify(opts):
    opts.dry_run = True
    opts.verbose = True
    opts.drift_is_error = True
    return _run_apply(opts, dry=True)


def cmd_errors(opts):
    if not os.path.exists(opts.error_file):
        print("no error file at %s" % opts.error_file)
        return 0
    with open(opts.error_file, "rb") as fh:
        sys.stdout.buffer.write(fh.read())
    return 0


# --------------------------------------------------------------------------


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="fswalk", description=__doc__.split("\n")[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version="fswalk " + __version__)
    sub = p.add_subparsers(dest="cmd")
    sub.required = True

    s = sub.add_parser("scan", help="walk a tree and write a manifest")
    s.add_argument("paths", nargs="+")
    s.add_argument("-o", "--output", default="manifest.mf",
                   help="manifest path, or - for stdout (default: manifest.mf)")
    s.add_argument("-j", "--jobs", type=positive_jobs, default=8,
                   help="worker threads (default 8)")
    s.add_argument("-x", "--exclude", action="append",
                   help="skip directories whose path contains this substring (repeatable)")
    s.add_argument("--xdev", action="store_true", help="do not cross filesystem boundaries")
    s.add_argument("--xattrs", action="store_true",
                   help="also capture extended attributes and ACLs (slower)")
    s.add_argument("--done-file", default=None,
                   help="record completed directories here to allow --resume")
    s.add_argument("--error-file", default=None, help="write errors here instead of stderr")
    s.add_argument("--resume", action="store_true",
                   help="append to an existing manifest, skipping completed directories")
    s.add_argument("-q", "--quiet", dest="progress", action="store_false", default=True)
    s.add_argument("--strict", action="store_true", help="exit nonzero if any errors occurred")
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("du", help="roll a manifest up into per-directory totals")
    d.add_argument("manifest", nargs="+", help="manifest file(s), or - for stdin")
    d.add_argument("-d", "--depth", type=int, default=None, help="max depth to print")
    d.add_argument("-H", "--human", action="store_true", help="human readable sizes")
    d.add_argument("-S", "--sort", action="store_true", help="sort by size, largest first")
    d.add_argument("--min-size", type=int, default=0, help="hide directories below this many bytes")
    d.add_argument("--user", type=int, default=None, help="only count files owned by this uid")
    d.add_argument("--by-user", action="store_true",
                   help="one line per user: name, uid, totals, largest first")
    d.add_argument("--by-user-dirs", action="store_true",
                   help="per-user directory breakdown, users and then their "
                        "directories largest first")
    d.add_argument("--count-links", dest="count_links", action="store_true", default=False,
                   help="count every hardlink separately (matches du -l); "
                        "default counts hardlinked content once, as du does")
    d.set_defaults(func=cmd_du)

    i = sub.add_parser("ids", help="summarise by uid/gid and flag orphaned IDs")
    i.add_argument("manifest", nargs="+")
    i.set_defaults(func=cmd_ids)

    def add_apply_args(sp):
        sp.add_argument("manifest", nargs="+", help="manifest file(s), or - for stdin")
        sp.add_argument("-j", "--jobs", type=positive_jobs, default=8,
                        help="worker threads (default 8)")
        sp.add_argument("--root", default=None, metavar="OLD=NEW",
                        help="rewrite path prefix OLD to NEW, and restrict to entries "
                             "under OLD (restore to a different mount)")
        sp.add_argument("--subtree", "--base", dest="subtree", action="append",
                        default=None, metavar="PATH",
                        help="only apply entries at or under PATH, matched against the "
                             "paths as scanned; repeatable")
        sp.add_argument("--strict-missing", action="store_true",
                        help="exit nonzero if any manifest entry is missing on disk")
        sp.add_argument("--no-owner", dest="owner", action="store_false", default=True,
                        help="do not restore uid/gid")
        sp.add_argument("--no-mode", dest="mode", action="store_false", default=True,
                        help="do not restore permission bits")
        sp.add_argument("--no-times", dest="times", action="store_false", default=True,
                        help="do not restore mtime/atime")
        sp.add_argument("--xattrs", action="store_true",
                        help="also restore extended attributes recorded by scan --xattrs")
        sp.add_argument("--report-missing", action="store_true",
                        help="list manifest entries that no longer exist")

    m = sub.add_parser(
        "modperms", help="change ownership and permissions across a live tree",
        epilog="Examples:\n"
               "  modperms --owner alice:staff /data/proj\n"
               "  modperms --file-mode 0644 --dir-mode 2775 /data/proj\n"
               "  modperms --mode g+w,o-rwx /data/proj\n"
               "  modperms --umask 027 /data/proj\n"
               "  modperms --mode a+rX /data/proj      # X sets x on dirs only",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    m.add_argument("paths", nargs="+")
    m.add_argument("--owner", dest="owner_spec", default=None, metavar="USER[:GROUP]",
                   help="new owner; names or numeric ids, ':group' for group only")
    mode_or_umask = m.add_mutually_exclusive_group()
    mode_or_umask.add_argument("--mode", default=None, metavar="SPEC",
                               help="octal (0644) or symbolic (g+w,o-rwx) "
                                    "mode for all entries")
    m.add_argument("--file-mode", default=None, metavar="SPEC",
                   help="mode for non-directories only")
    m.add_argument("--dir-mode", default=None, metavar="SPEC",
                   help="mode for directories only")
    mode_or_umask.add_argument("--umask", default=None, metavar="OCTAL",
                               help="clear these bits from each entry's "
                                    "existing mode (e.g. 027)")
    m.add_argument("--type", choices=["f", "d", "l"], default=None,
                   help="only touch entries of this type")
    m.add_argument("-j", "--jobs", type=positive_jobs, default=8,
                   help="worker threads (default 8)")
    m.add_argument("-x", "--exclude", action="append",
                   help="skip directories whose path contains this substring")
    m.add_argument("--xdev", action="store_true", help="do not cross filesystem boundaries")
    m.add_argument("--backup", default=None, metavar="FILE",
                   help="write the pre-change manifest here (default: auto-named)")
    m.add_argument("--no-backup", action="store_true",
                   help="do not keep a pre-change manifest (change is irreversible)")
    m.add_argument("--temp-manifest", default=None, help=argparse.SUPPRESS)
    m.add_argument("-n", "--dry-run", action="store_true",
                   help="report what would change without changing it")
    m.add_argument("-v", "--verbose", action="store_true", help="print every change")
    m.add_argument("-q", "--quiet", dest="progress", action="store_false", default=True)
    m.set_defaults(func=cmd_modperms)

    x = sub.add_parser("xattrs", help="list extended attributes and ACLs")
    x.add_argument("manifest", nargs="+", help="manifest file(s), or - for stdin")
    x.add_argument("--name", default=None,
                   help="only attributes whose name contains this substring")
    x.add_argument("--path", default=None,
                   help="only paths containing this substring")
    x.add_argument("--files-only", action="store_true",
                   help="just list paths that have any extended attribute")
    x.add_argument("--summary", action="store_true",
                   help="count files per attribute name instead of listing")
    x.add_argument("--base64", action="store_true",
                   help="always base64 values instead of decoding ACLs and text")
    x.set_defaults(func=cmd_xattrs)

    r = sub.add_parser("restore", help="reapply ownership, permissions and times")
    add_apply_args(r)
    r.add_argument("-n", "--dry-run", action="store_true",
                   help="report what would change without changing it")
    r.add_argument("-v", "--verbose", action="store_true", help="print every change")
    r.set_defaults(func=cmd_restore)

    v = sub.add_parser("verify", help="report drift between a manifest and the tree")
    add_apply_args(v)
    v.set_defaults(func=cmd_verify)

    e = sub.add_parser("errors", help="show recorded scan errors")
    e.add_argument("error_file")
    e.set_defaults(func=cmd_errors)

    opts = p.parse_args(argv)

    opts.subtrees = []
    for sub_path in (getattr(opts, "subtree", None) or []):
        opts.subtrees.append(os.fsencode(os.path.abspath(sub_path).rstrip("/")))

    opts.old_root = opts.new_root = None
    if getattr(opts, "root", None):
        if "=" not in opts.root:
            p.error("--root must look like OLD=NEW")
        o, n = opts.root.split("=", 1)
        opts.old_root = os.fsencode(os.path.abspath(o).rstrip("/"))
        opts.new_root = os.fsencode(os.path.abspath(n).rstrip("/"))

    return opts.func(opts)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        # downstream closed (head, grep -q); silence the interpreter shutdown noise
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except Exception:
            pass
        sys.exit(0)
