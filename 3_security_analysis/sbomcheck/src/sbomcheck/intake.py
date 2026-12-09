"""Decide which pipeline an input goes through, and unpack software archives safely.

  *.json                         -> "sbom"     check the SBOM directly
  *.zip, *.tar, *.tar.gz, *.tgz,
  *.tar.bz2, *.tar.xz            -> "archive"  unpack, generate an SBOM, then check it
  a directory                    -> "directory" same as an archive, without unpacking (for CI checkouts)
  https://github.com/<owner>/<repo>            a shallow clone of the default branch into a temporary
                                               directory, which then goes the way of a directory

Archives are untrusted input. Extraction never writes outside the target directory, never creates
links or device files, and stops at a size and file-count limit.
"""
from __future__ import annotations

import hashlib
import lzma
import os
import re
import shutil
import subprocess
import tarfile
import zipfile
import zlib

ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
MAX_FILES = 400_000
MAX_BYTES = 8 * 1024 ** 3


class IntakeError(ValueError):
    pass


def classify(path: str) -> str:
    """Return "sbom", "archive" or "directory" from the path alone."""
    if os.path.isdir(path):
        return "directory"
    low = path.lower()
    if low.endswith(".json"):
        return "sbom"
    if low.endswith(ARCHIVE_SUFFIXES):
        return "archive"
    raise IntakeError(
        f"cannot tell what {os.path.basename(path)!r} is: expected a .json SBOM, a directory, or a software "
        f"archive ({', '.join(ARCHIVE_SUFFIXES)})")


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def identify(path: str, kind: str, skip_top: tuple = ()) -> dict:
    """What identifies the input: SHA-256 and size of a file, or a digest over a directory tree.

    The tree digest is the SHA-256 of one line per entry, sorted by relative path:
    "<path>\\0<sha256 of the file>" for a regular file, "<path>\\0link:<target>" for a symbolic link.
    `skip_top` names top-level directories to leave out; a clone made by this run leaves out `.git`,
    whose files differ from one clone of the same commit to the next.
    """
    if kind != "directory":
        return {"sha256": file_sha256(path), "bytes": os.path.getsize(path)}
    entries, total = [], 0
    for base, dirs, names in os.walk(path):
        if base == path:
            dirs[:] = [d for d in dirs if d not in skip_top]
        dirs.sort()
        for n in names:
            full = os.path.join(base, n)
            rel = os.path.relpath(full, path).replace(os.sep, "/")
            if os.path.islink(full):
                entries.append(f"{rel}\0link:{os.readlink(full)}")
            elif os.path.isfile(full):
                entries.append(f"{rel}\0{file_sha256(full)}")
                total += os.path.getsize(full)
    entries.sort()
    digest = hashlib.sha256("\n".join(entries).encode("utf8", "surrogateescape")).hexdigest()
    return {"tree_sha256": digest, "files": len(entries), "bytes": total}


# A public GitHub repository, given as its HTTPS address. Nothing else is taken: no other host, no
# other scheme, no branch, tag or path below the repository, no credentials in the address.
_GITHUB = re.compile(r"https://github\.com/(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/(?P<repo>[A-Za-z0-9._-]{1,100})",
                     re.IGNORECASE)
_URL_LIKE = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*://|git@)")
CLONE_TIMEOUT = 1800        # seconds


def repository(text: str) -> dict | None:
    """The GitHub repository `text` names, or None when `text` is not an address at all.

    Accepted: https://github.com/<owner>/<repo>, also with a trailing "/" or ".git". An address of
    another kind is refused here, so that it is not taken for a file name."""
    if not _URL_LIKE.match(text):
        return None
    address = text[:-1] if text.endswith("/") else text
    m = _GITHUB.fullmatch(address)
    repo = m.group("repo") if m else ""
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not m or repo in ("", ".", ".."):
        raise IntakeError(f"unsupported address {text!r}: a repository is given as https://github.com/<owner>/<repo> "
                          "(public GitHub repositories over HTTPS, default branch)")
    owner = m.group("owner")
    return {"host": "github.com", "owner": owner, "repository": repo, "url": text,
            "clone_url": f"https://github.com/{owner}/{repo}.git"}


def clone(repo: dict, dest: str, timeout: int = CLONE_TIMEOUT) -> dict:
    """`git clone --depth 1` of the default branch into `dest`/<repository>. Returns the checkout and its commit.

    Git is called with an argument list, never through a shell, and never asks for credentials: a
    repository that is private or does not exist fails instead of waiting for a password."""
    target = os.path.join(dest, repo["repository"])
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    try:
        p = subprocess.run(["git", "clone", "--depth", "1", "--quiet", "--", repo["clone_url"], target],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                           env=env, timeout=timeout)
    except FileNotFoundError:
        raise IntakeError(f"source download failed: git is not installed; it is needed to fetch {repo['url']}") from None
    except subprocess.TimeoutExpired:
        raise IntakeError(f"source download failed: git clone of {repo['clone_url']} did not finish within "
                          f"{timeout} seconds") from None
    if p.returncode != 0 or not os.path.isdir(target):
        said = [x.strip() for x in (p.stderr or "").splitlines() if x.strip()]
        why = "; ".join(said[-2:]) if said else f"git exited with {p.returncode}"
        if re.search(r"could not read Username|Authentication failed|Repository not found|returned error: 40[134]", why):
            why += " (the repository does not exist or is not public)"
        raise IntakeError(f"source download failed: git clone of {repo['clone_url']} failed (exit {p.returncode}): {why}")

    def git(*args):
        q = subprocess.run(["git", "-C", target, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           errors="replace", env=env, timeout=60)
        return q.stdout.strip() if q.returncode == 0 else ""

    commit = git("rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit):
        raise IntakeError(f"source download failed: {repo['clone_url']} was cloned, but it has no commit to check out")
    return {"root": target, "commit": commit, "branch": git("rev-parse", "--abbrev-ref", "HEAD") or None}


def _safe_target(dest: str, name: str) -> str | None:
    """Absolute path for an archive member, or None when it would land outside `dest`."""
    name = name.replace("\\", "/")
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        return None
    target = os.path.normpath(os.path.join(dest, name))
    return target if target == dest or target.startswith(dest + os.sep) else None


def _commit_id(text) -> str | None:
    """A Git commit id as `git archive` records it in an archive, or None."""
    if isinstance(text, bytes):
        text = text.decode("ascii", "ignore")
    text = (text or "").strip()
    return text if re.fullmatch(r"[0-9a-f]{40}", text) else None


def extract(archive: str, dest: str) -> dict:
    """Unpack `archive` into `dest`. Returns {"root", "files", "bytes", "skipped", "commit"}.

    `root` is the single top-level directory when the archive has exactly one, else `dest`.
    `skipped` counts members that were refused: links, devices, and paths that escape `dest`.
    `commit` is the commit id the archive itself records, if it was made by `git archive` (as the source
    archives of GitHub and GitLab are): the comment of a zip file, the pax global header of a tar file.
    """
    if not os.path.isfile(archive):
        raise IntakeError(f"no such file: {archive}")
    dest = os.path.abspath(dest)
    os.makedirs(dest, exist_ok=True)
    files = total = skipped = 0
    commit = None

    def account(size: int):
        nonlocal files, total
        files += 1
        total += size
        if files > MAX_FILES or total > MAX_BYTES:
            raise IntakeError("archive is too large to unpack (file-count or size limit reached)")

    low = archive.lower()
    try:
        if low.endswith(".zip"):
            with zipfile.ZipFile(archive) as zf:
                commit = _commit_id(zf.comment)
                for info in zf.infolist():
                    target = _safe_target(dest, info.filename)
                    is_link = (info.external_attr >> 16) & 0o170000 == 0o120000
                    if target is None or is_link:
                        skipped += 1
                        continue
                    if info.is_dir():
                        os.makedirs(target, exist_ok=True)
                        continue
                    account(info.file_size)
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with zf.open(info) as src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out)
        else:
            with tarfile.open(archive) as tf:
                for m in tf:
                    target = _safe_target(dest, m.name)
                    if target is None or not (m.isreg() or m.isdir()):
                        skipped += 1          # links, devices, fifos, escaping paths
                        continue
                    if m.isdir():
                        os.makedirs(target, exist_ok=True)
                        continue
                    account(m.size)
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    src = tf.extractfile(m)
                    with open(target, "wb") as out:
                        shutil.copyfileobj(src, out)
                commit = _commit_id(tf.pax_headers.get("comment"))
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError,
            NotImplementedError, RuntimeError) as e:     # truncated, corrupt, encrypted or unsupported archives
        raise IntakeError(f"cannot unpack {archive}: {e}") from e

    entries = [e for e in os.listdir(dest) if not e.startswith("__MACOSX")]
    root = os.path.join(dest, entries[0]) if len(entries) == 1 and os.path.isdir(os.path.join(dest, entries[0])) else dest
    return {"root": root, "files": files, "bytes": total, "skipped": skipped, "commit": commit}
