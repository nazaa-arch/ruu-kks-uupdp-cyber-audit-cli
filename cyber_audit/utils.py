"""Shared filesystem, text, and redaction helpers."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Iterator

from cyber_audit.models import AuditConfig

BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".7z",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp3",
        ".mp4",
        ".mov",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyc",
        ".pyo",
        ".sqlite",
        ".db",
    }
)

PLACEHOLDER_VALUES = frozenset(
    {
        "",
        "changeme",
        "change_me",
        "change-me",
        "replace_me",
        "replace-me",
        "your_secret_here",
        "your-secret-here",
        "your_api_key",
        "your-api-key",
        "example",
        "sample",
        "placeholder",
        "dummy",
        "test",
        "testing",
        "xxx",
        "xxxx",
        "redacted",
        "<redacted>",
        "<secret>",
        "<password>",
        "<token>",
        "none",
        "null",
        "false",
        "true",
    }
)


def is_excluded_path(rel_path: str, exclude_patterns: tuple[str, ...]) -> bool:
    """Return True if rel_path matches any configured glob or prefix pattern."""
    normalized = rel_path.replace("\\", "/")
    for pattern in exclude_patterns:
        pat = pattern.replace("\\", "/").strip()
        if not pat:
            continue
        if fnmatch.fnmatch(normalized, pat) or normalized.startswith(pat.rstrip("/") + "/"):
            return True
    return False


def iter_project_files(root: Path, config: AuditConfig) -> Iterator[tuple[Path, str]]:
    """Yield (absolute_path, posix_relative_path) for readable text files."""
    exclude_dir_set = set(config.exclude_dirs)
    for current_root, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dir_set)
        current_path = Path(current_root)
        for filename in sorted(files):
            file_path = current_path / filename
            try:
                rel_path = file_path.relative_to(root).as_posix()
            except ValueError:
                rel_path = filename

            if is_excluded_path(rel_path, config.exclude_paths):
                continue

            if file_path.suffix.lower() in BINARY_EXTENSIONS:
                continue

            try:
                size = file_path.stat().st_size
            except OSError:
                continue
            if size > config.max_file_size_bytes:
                continue

            yield file_path, rel_path


def read_text_safe(file_path: Path) -> str | None:
    """Read a text file if it does not look binary; return None on unreadable files."""
    try:
        raw = file_path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def is_placeholder_value(value: str) -> bool:
    """Detect common template/placeholder/env-var reference values."""
    cleaned = value.strip().strip("\"'`")
    lower = cleaned.lower()
    if lower in PLACEHOLDER_VALUES:
        return True
    if cleaned.startswith("${") and cleaned.endswith("}"):
        return True
    if cleaned.startswith("$") and " " not in cleaned and len(cleaned) < 64:
        return True
    if cleaned.startswith("{{") and cleaned.endswith("}}"):
        return True
    if cleaned.startswith("<") and cleaned.endswith(">"):
        return True
    if "os.environ" in lower or "os.getenv" in lower or "process.env" in lower:
        return True
    if set(lower) <= {"x", "*", "."} and len(lower) >= 3:
        return True
    return False


def mask_secret(text: str, keep_prefix: int = 4) -> str:
    """Redact sensitive tokens while preserving enough prefix for debugging."""
    stripped = text.strip()
    if len(stripped) <= keep_prefix + 2:
        return "*" * max(4, len(stripped))
    return f"{stripped[:keep_prefix]}***[REDACTED]"
