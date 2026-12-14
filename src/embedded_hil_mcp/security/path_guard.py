"""Windows-hardened path validation and sandbox containment."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Sequence

from .errors import (
    E_ARGUMENT,
    E_DENIED,
    E_NOT_FOUND,
    E_PATH,
    E_POLICY,
    E_REPARSE,
    E_ROOT,
    E_TOO_LARGE,
    SecurityError,
)

_ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_RESERVED_RE = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$", re.IGNORECASE)
_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")


@dataclass(frozen=True)
class AuthorizedRoot:
    alias: str
    path: Path


@dataclass(frozen=True)
class ResolvedPath:
    root: AuthorizedRoot
    path: Path
    rel_path: str
    size: int | None = None


def _is_windows_special(value: str) -> bool:
    return value.startswith("\\\\") or value.startswith("//")


def _is_within_ci(root: Path, candidate: Path) -> bool:
    """Case-insensitive containment check on Windows, exact on POSIX."""
    root_norm = os.path.normcase(os.path.abspath(str(root)))
    cand_norm = os.path.normcase(os.path.abspath(str(candidate)))
    try:
        return os.path.commonpath([root_norm, cand_norm]) == root_norm
    except ValueError:
        return False


def _rel_within_ci(root: Path, candidate: Path) -> str | None:
    if not _is_within_ci(root, candidate):
        return None
    rel = os.path.relpath(str(candidate), str(root))
    return "" if rel == "." else rel.replace("\\", "/")


def _guarded_system_dirs() -> tuple[set[str], list[str]]:
    exact: set[str] = set()
    for candidate in (os.environ.get("USERPROFILE"), os.environ.get("HOME"), "C:\\Users", "C:\\"):
        if candidate:
            exact.add(os.path.normcase(os.path.abspath(candidate)))

    trees: list[str] = []
    for candidate in (
        os.environ.get("SystemRoot"),
        os.environ.get("ProgramFiles"),
        os.environ.get("ProgramFiles(x86)"),
        os.environ.get("ProgramData"),
    ):
        if candidate:
            trees.append(os.path.normcase(os.path.abspath(candidate)))
    return exact, trees


def _check_segments(parts: Sequence[str], *, code: str) -> None:
    for part in parts:
        if not part or part == ".":
            continue
        if part == "..":
            raise SecurityError(code, "Parent traversal segments ('..') are denied.")
        if part.endswith(".") or part.endswith(" "):
            raise SecurityError(code, "Path segments ending with a dot or space are denied.")
        if _RESERVED_RE.match(part):
            raise SecurityError(code, f"Reserved device name {part!r} is denied.")


def validate_root(path_str: str, alias: str = "workspace") -> AuthorizedRoot:
    """Validate an authorized root directory before admitting it to policy."""
    if not isinstance(alias, str) or not _ALIAS_RE.match(alias):
        raise SecurityError(E_POLICY, f"Invalid root alias: {alias!r}")
    if not isinstance(path_str, str) or not path_str or len(path_str) > 4096:
        raise SecurityError(E_POLICY, "Each root must be a non-empty path string.")
    if any(ord(ch) < 32 for ch in path_str):
        raise SecurityError(E_POLICY, "Control characters are not allowed in roots.")
    if _is_windows_special(path_str):
        raise SecurityError(E_POLICY, "UNC and device paths are not allowed as roots.")
    if os.name == "nt":
        if not _DRIVE_ABS_RE.match(path_str):
            raise SecurityError(E_POLICY, "Each root must be an absolute local drive path.")
        if ":" in path_str[2:]:
            raise SecurityError(E_POLICY, "Alternate data stream paths are not allowed in roots.")
    else:
        if not os.path.isabs(path_str):
            raise SecurityError(E_POLICY, "Each root must be an absolute path.")

    abs_str = os.path.abspath(path_str)
    drive, tail = os.path.splitdrive(abs_str)
    if abs_str == os.path.abspath(drive + os.sep) or abs_str == os.sep:
        raise SecurityError(E_POLICY, "Drive and filesystem roots cannot be authorized.")

    norm_abs = os.path.normcase(abs_str)
    exact_guards, tree_guards = _guarded_system_dirs()
    if norm_abs in exact_guards:
        raise SecurityError(E_POLICY, "User profile and drive roots cannot be authorized.")
    for tree in tree_guards:
        if norm_abs == tree or norm_abs.startswith(tree + os.sep):
            raise SecurityError(E_POLICY, "System and program directories cannot be authorized.")

    _check_segments(Path(tail).parts, code=E_POLICY)

    p = Path(abs_str)
    if not p.exists():
        raise SecurityError(E_POLICY, f"Authorized root does not exist: {abs_str}")
    if os.path.islink(abs_str) or not p.is_dir():
        raise SecurityError(E_POLICY, "Authorized root must be an ordinary directory, not a link.")

    real_str = os.path.realpath(abs_str)
    if os.path.normcase(real_str) != norm_abs:
        raise SecurityError(E_POLICY, "Authorized roots must not traverse a symlink or junction.")

    return AuthorizedRoot(alias=alias, path=Path(real_str))


def _normalize_request_path(raw_path: str) -> tuple[str, bool]:
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) > 4096:
        raise SecurityError(E_ARGUMENT, "path must be a non-empty string.")
    if any(ord(ch) < 32 for ch in raw_path):
        raise SecurityError(E_PATH, "Control characters are not allowed in paths.")

    norm_slashes = raw_path.replace("/", "\\") if os.name == "nt" else raw_path
    if _is_windows_special(norm_slashes):
        raise SecurityError(E_PATH, "UNC, device, and extended-length paths are denied.")

    is_abs = bool(_DRIVE_ABS_RE.match(norm_slashes)) if os.name == "nt" else norm_slashes.startswith("/")
    if os.name == "nt":
        if is_abs:
            if ":" in norm_slashes[2:]:
                raise SecurityError(E_PATH, "Alternate data stream paths are denied.")
        else:
            if ":" in norm_slashes:
                raise SecurityError(E_PATH, "Alternate data stream and drive-relative paths are denied.")
    else:
        if _DRIVE_ABS_RE.match(norm_slashes):
            raise SecurityError(E_DENIED, "Windows drive paths are outside POSIX authorized roots.")
        if ":" in norm_slashes:
            raise SecurityError(E_PATH, "Alternate data stream and colon paths are denied.")
        if "\\" in norm_slashes:
            raise SecurityError(E_PATH, "Backslash separators are denied on POSIX paths.")

    sep = "\\" if os.name == "nt" else "/"
    raw_parts = norm_slashes.split(sep)
    check_parts = raw_parts[1:] if is_abs and os.name == "nt" else raw_parts
    _check_segments(check_parts, code=E_PATH)

    if is_abs:
        return os.path.abspath(norm_slashes), True

    kept = [part for part in raw_parts if part not in ("", ".")]
    return os.path.join(*kept) if kept else ".", False


def _choose_root(
    roots: Sequence[AuthorizedRoot],
    normalized: str,
    is_abs: bool,
    root_alias: str | None,
) -> tuple[AuthorizedRoot, str]:
    if not roots:
        raise SecurityError(E_DENIED, "No authorized roots are configured (default-deny).")

    if is_abs:
        cand = Path(normalized)
        for root in roots:
            rel = _rel_within_ci(root.path, cand)
            if rel is not None:
                return root, rel
        raise SecurityError(E_DENIED, "Target path is outside every authorized root.")

    if root_alias:
        for root in roots:
            if root.alias == root_alias:
                return root, "" if normalized == "." else normalized
        raise SecurityError(E_ROOT, f"Unknown root alias: {root_alias!r}")

    parts = Path(normalized).parts
    if parts:
        for root in roots:
            if root.alias == parts[0]:
                rest = os.path.join(*parts[1:]) if len(parts) > 1 else ""
                return root, rest

    if len(roots) == 1:
        return roots[0], "" if normalized == "." else normalized

    raise SecurityError(
        E_ROOT,
        "Multiple roots configured; pass root_alias or prefix path with '<alias>/...'.",
    )


def _verify_no_reparse_escape(root: AuthorizedRoot, target: Path) -> Path:
    """Walk components from root to target rejecting symlinks/reparse escapes."""
    rel = _rel_within_ci(root.path, target)
    if rel is None:
        raise SecurityError(E_DENIED, "Target escaped authorized root.")

    cur = root.path
    if rel:
        for part in Path(rel).parts:
            cur = cur / part
            if os.path.islink(cur):
                raise SecurityError(E_REPARSE, f"Symbolic link / junction segment denied: {part}")

    real_target = Path(os.path.realpath(target))
    if not _is_within_ci(root.path, real_target):
        raise SecurityError(E_REPARSE, "Resolved realpath escapes authorized root.")
    return real_target


def resolve_safe_path(
    roots: Sequence[AuthorizedRoot],
    raw_path: str,
    *,
    root_alias: str | None = None,
    want: Literal["file", "dir", "any"] = "file",
    max_bytes: int | None = None,
) -> ResolvedPath:
    """Resolve and verify a path inside an authorized root."""
    normalized, is_abs = _normalize_request_path(raw_path)
    root, rel = _choose_root(roots, normalized, is_abs, root_alias)
    candidate = root.path if not rel else root.path / rel

    if not candidate.exists():
        raise SecurityError(E_NOT_FOUND, f"Target not found: {rel or root.alias}")

    real_target = _verify_no_reparse_escape(root, candidate)

    if want == "file" and not real_target.is_file():
        raise SecurityError(E_PATH, "Target must be an ordinary file.")
    if want == "dir" and not real_target.is_dir():
        raise SecurityError(E_PATH, "Target must be a directory.")

    size: int | None = None
    if real_target.is_file():
        stat_res = real_target.stat()
        size = stat_res.st_size
        if max_bytes is not None and size > max_bytes:
            raise SecurityError(
                E_TOO_LARGE,
                f"File size {size} bytes exceeds configured limit {max_bytes} bytes.",
            )

    display_rel = _rel_within_ci(root.path, real_target) or ""
    return ResolvedPath(root=root, path=real_target, rel_path=display_rel, size=size)
