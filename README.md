# fswalk

Parallel filesystem walk, manifest, disk usage rollup, and bulk metadata
management for large trees.

A single Python file with no dependencies outside the standard library. It runs
on any Python 3.6 or newer, which means the system `python3` on essentially any
Linux host — no virtualenv, no pip, no compiler, no module system.

It exists because `du` is single-threaded and answers only one question, and
because most of the alternatives either need MPI, need a build, or fall over on
the things a real multi-user filesystem actually contains: filenames that
aren't valid UTF-8, files owned by deleted accounts, directories you can't read,
and files that vanish mid-walk.

## Install

```sh
curl -O <wherever-you-put-it>/fswalk.py
chmod +x fswalk.py
./fswalk.py --version
```

That's the whole installation. Copy it to `~/bin` or `/usr/local/bin` if you
want it on your `PATH`.

## The idea

Everything is built around one artifact: a **manifest**, produced by a single
parallel walk of the tree. The manifest records every attribute needed to
describe the tree's metadata, and every other subcommand either reads it or
writes it.

```
                    ┌──────────────┐
   filesystem ──────│  scan        │──────▶ manifest
                    └──────────────┘            │
                                                │
                    ┌───────────────────────────┼───────────────────────┐
                    │                           │                       │
                    ▼                           ▼                       ▼
              du / ids / xattrs           verify / restore          modperms
              (read only)                 (reapply state)      (change + backup)
```

Because the manifest is a plain append-only text stream rather than a database,
a crash six hours into a scan keeps everything written up to that point, and you
can pipe it, `grep` it, `sort` it, or compress it with whatever you like.

## Quick start

```sh
# walk a tree
./fswalk.py scan /data/projects -o projects.mf -j 32

# what's big
./fswalk.py du projects.mf -H -S -d 2

# who owns it, and are any owners orphaned
./fswalk.py ids projects.mf

# later: has anything drifted?
./fswalk.py verify projects.mf

# put it back the way it was
./fswalk.py restore projects.mf
```

## Subcommands

| Command | Purpose |
|---|---|
| `scan` | Walk a tree and write a manifest |
| `du` | Roll a manifest up into per-directory totals |
| `ids` | Summarise by uid/gid, flag orphaned IDs |
| `xattrs` | List extended attributes and ACLs from a manifest |
| `verify` | Report where the tree has drifted from a manifest |
| `restore` | Reapply ownership, permissions and timestamps |
| `modperms` | Bulk-change ownership and permissions on a live tree |
| `errors` | Show errors recorded during a scan |

### scan

```sh
./fswalk.py scan PATH... -o manifest.mf [-j N] [--xattrs] [--xdev]
                         [-x SUBSTRING] [--done-file F] [--error-file F]
                         [--resume] [-q] [--strict]
```

Walks the given paths with `-j` worker threads (default 8) and writes a
manifest. `stat` is I/O-bound, not CPU-bound, so threads help substantially on
network and parallel filesystems where every `stat` is a round trip to a
metadata server.

`-o -` writes to stdout, so you can pipe:

```sh
./fswalk.py scan /data -o - | pigz > data.mf.gz
```

`--xattrs` additionally captures extended attributes and POSIX ACLs. It costs
two extra syscalls per entry, so leave it off unless the tree uses them.

`--done-file` records completed directories; `--resume` then appends to an
existing manifest and skips them. Ctrl-C flushes cleanly and tells you so.

Errors never stop the walk. Unreadable directories, dangling symlinks, and
files that disappear mid-scan are recorded (or silently skipped, for the
`ENOENT`/`ESTALE` races that are normal on a live filesystem) and the walk
continues.

### du

```sh
./fswalk.py du manifest.mf [-d DEPTH] [-H] [-S] [--min-size N]
                           [--user UID] [--count-links]
```

Output columns, tab-separated:

```
allocated   apparent   subtree-files   own-files   path
```

Allocated size comes from `st_blocks × 512` and matches `du` byte for byte,
including directory inodes. Apparent size comes from `st_size` and matches
`du --apparent-size`. Hardlinked content is counted once by default, as `du`
does; `--count-links` gives you the `du -l` number instead.

Both hardlink numbers are worth knowing before an archive-based migration: the
deduplicated figure is real space consumed, the counted figure is what you get
if the archive format doesn't preserve links.

### ids

```sh
./fswalk.py ids manifest.mf
```

```
USERS
ID           NAME                               SIZE          COUNT
1042         jsmith                            2.1T          184291
75794        <ORPHANED>                      412.3G           88104
  -> 88104 files, 412.3G under IDs with no entry
```

Orphaned IDs — files owned by accounts that no longer exist in `passwd` or
`group` — are common on long-lived shared filesystems and are a genuine hazard
for any migration that resolves ownership by name. This tells you how much data
is affected before you commit to an approach.

### xattrs

```sh
./fswalk.py xattrs manifest.mf [--name SUB] [--path SUB]
                               [--files-only] [--summary] [--base64]
```

Requires a manifest scanned with `--xattrs`.

POSIX ACLs are decoded into `getfacl`-style text rather than dumped as base64:

```
/data/proj/f3   system.posix_acl_access   user::rw-,user:1001:r-x,group::r--,mask::r-x,other::r--
```

Named user and group entries show numeric IDs deliberately, for the same reason
as everywhere else — those IDs may be orphaned. Non-ACL values print as text
when they're printable UTF-8, base64 with a `b64:` prefix otherwise.
`--summary` counts files per attribute name, which is the fastest way to find
out whether ACLs are in use across a large tree at all.

### verify

```sh
./fswalk.py verify manifest.mf [--root OLD=NEW] [--subtree PATH]
                               [--report-missing] [--strict-missing]
                               [--no-owner] [--no-mode] [--no-times] [-j N]
```

Compares the live tree against a manifest and prints every entry whose
ownership, mode, or timestamps differ. Changes nothing. Exits 0 when nothing
differs.

`--report-missing` additionally lists manifest entries that no longer exist on
disk — the check for files lost in transit. `--strict-missing` makes those
affect the exit status. Both `--root` and `--subtree` work here too.

### restore

```sh
./fswalk.py restore manifest.mf [-n] [-v] [--root OLD=NEW] [--subtree PATH]
                                [--xattrs] [--report-missing] [--strict-missing]
                                [--no-owner] [--no-mode] [--no-times] [-j N]
```

Reapplies uid, gid, mode (including setuid, setgid and sticky bits), mtime and
atime from the manifest. With `--xattrs`, also extended attributes and ACLs.

Directories are applied **deepest-first**. Restoring a parent's restrictive mode
before its children have been touched would lock you out of the subtree; this
ordering makes that impossible. Only directory records are buffered for the
ordered pass, so memory stays proportional to the number of directories rather
than the number of files.

Needs root for `chown` to another user. It warns rather than failing silently
partway through.

Always run `-n` first.

#### Applying a manifest to part of a tree

A manifest describes the tree as it was scanned. Two options let you apply it to
something narrower or somewhere else, and they compose.

`--subtree PATH` (also spelled `--base`) applies only the entries at or under
`PATH`, in place. Repeatable.

```sh
./fswalk.py restore projects.mf --base /data/projects/dir1/dir2
```

`--root OLD=NEW` rewrites the path prefix **and restricts to entries under
`OLD`**. So if you scanned `/data/projects` but copied only
`/data/projects/dir1/dir2` somewhere else, this does the right thing without
any extra flags:

```sh
./fswalk.py restore projects.mf --root /data/projects/dir1/dir2=/scratch/dir2
```

Both are matched against the paths **as they appear in the manifest**, before
any rewriting, so you always select using the paths you scanned.

Entries filtered out this way are counted as `outside scope` in the summary,
which distinguishes correct scoping from a mistyped prefix that matched
nothing:

```
4 entries checked, changed 4, 0 missing, 4 outside scope, 0 failed
```

If everything is filtered out and nothing was merely missing, it says so
explicitly rather than reporting a successful no-op.

#### Partial copies

Manifest entries that don't exist on disk are skipped and counted as `missing`.
That's the normal case when you've copied only part of a tree, so it isn't an
error by default. `--report-missing` lists them; `--strict-missing` makes them
change the exit status, which is what you want when you're using `verify` as an
acceptance test after a migration:

```sh
./fswalk.py verify projects.mf --report-missing --strict-missing
```

### modperms

```sh
./fswalk.py modperms PATH... [--owner USER[:GROUP]]
                             [--mode SPEC] [--file-mode SPEC] [--dir-mode SPEC]
                             [--umask OCTAL] [--type f|d|l]
                             [--backup FILE | --no-backup] [-n] [-v] [-j N]
```

Bulk ownership and permission changes across a live tree.

```sh
./fswalk.py modperms --owner alice:staff /data/proj
./fswalk.py modperms --file-mode 0644 --dir-mode 2775 /data/proj
./fswalk.py modperms --mode 'a+rX,go-w' /data/proj
./fswalk.py modperms --umask 027 /data/proj
```

**Every run is reversible.** Before changing anything it walks the tree and
writes a pre-image manifest (auto-named `fswalk-preimage-<timestamp>.mf` unless
you pass `--backup`). Undo is:

```sh
./fswalk.py restore fswalk-preimage-1756304812.mf
```

**A bare octal `--mode` with no execute bits is refused.** `--mode 0644` applied
across a tree strips the execute bit from every directory and makes the whole
subtree untraversable. Use `--file-mode`/`--dir-mode`, or a symbolic mode with
`X`, or `--umask`.

`--mode` accepts full chmod symbolic syntax: `g+w`, `o-rwx`, `u=rwx,go=rx`,
`g+s`, `+t`, `g=u`, and `X` (execute on directories and already-executable files
only). The parser was differential-tested against GNU `chmod` across 440
combinations of spec, starting mode, and file-vs-directory, including the POSIX
rule that `=` leaves setuid and setgid alone on directories unless `s` is named.

`--owner` takes names or numeric IDs in any of `user`, `user:group`, `:group`,
`user:` (the user's primary group, as `chown` does), or `uid:gid`.

### errors

```sh
./fswalk.py errors projects.err
```

Dumps the error file written by `scan --error-file`.

## Manifest format

NUL-terminated records, tab-separated fields, **path last**:

```
type \t uid \t gid \t mode \t nlink \t size \t blocks \t mtime \t atime \t dev \t ino \t path \0
```

| Field | Meaning |
|---|---|
| `type` | `f` regular, `d` directory, `l` symlink, `o` other (fifo, socket, device) |
| `mode` | Octal permission bits including setuid/setgid/sticky |
| `size` | Apparent size, bytes (`st_size`) |
| `blocks` | Allocated size, bytes (`st_blocks × 512`) |
| `mtime`, `atime` | Integer nanoseconds |
| `dev`, `ino` | Device and inode, for hardlink detection |

With `--xattrs`, extended attributes get their own records:

```
x \t base64(name) \t base64(value) \t path \0
```

Two format decisions worth understanding:

**Path is the last field.** Filenames may legally contain spaces, tabs and
newlines. Splitting on the first N tabs leaves everything after them as the
path, so any byte in a filename is unambiguous.

**Paths are written as raw bytes.** Filenames that aren't valid UTF-8 round trip
exactly rather than being mangled into replacement characters. A path you can't
reproduce byte-for-byte is a path you can't `chown` later.

Manifests from earlier versions without the `atime` column are still readable.

## Processing manifests with other tools

The format is deliberately shell-friendly:

```sh
# every file owned by uid 75794
tr '\0' '\n' < projects.mf | awk -F'\t' '$2 == 75794'

# total apparent bytes
tr '\0' '\n' < projects.mf | awk -F'\t' '$1 == "f" { n += $6 } END { print n }'

# setuid files (mode's leading octal digit has the 4 bit)
tr '\0' '\n' < projects.mf | awk -F'\t' 'length($4) == 4 && $4 ~ /^[4567]/'
```

`tr` is only safe when you know no filename contains a newline; for anything
load-bearing, read the records with a real NUL-aware parser.

## Notes for very large trees

Shard by subdirectory rather than making one run over everything. `--resume`
covers crashes, but separate manifests let you start reading numbers out of
finished shards while the rest is still running, and let you re-run just the
shard that failed.

```sh
for d in /data/projects/*/; do
    n=$(basename "$d")
    ./fswalk.py scan "$d" -o "mf/$n.mf" --done-file "mf/$n.done" \
                --error-file "mf/$n.err" -j 16 -q
done
./fswalk.py du mf/*.mf -H -S -d 1
```

`du`, `ids` and `xattrs` all accept multiple manifests and aggregate across
them.

A high `-j` against a shared metadata server is a real load. On a busy
production filesystem, talk to whoever runs it before pointing 32 threads at
the whole tree.

## Exit status

`0` success. `1` errors occurred during the operation, or entries were missing
under `--strict-missing`. `2` bad arguments, or a refused operation such as an
unsafe directory mode.

## Limitations

- Linux-oriented. Extended attributes and `st_blocks` semantics differ
  elsewhere; the walk and rollup still work, the xattr features don't.
- `restore` reapplies metadata to files that already exist. It doesn't create
  files, recreate symlinks, or restore contents. It's a metadata tool.
- Permission bits can't be set on symlinks; Linux has no `lchmod`. Ownership
  can, and is.
- `chown` to another user requires root.
