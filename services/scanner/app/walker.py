import os
import stat
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MAX_SCAN_FILE_BYTES = 512 * 1024  # 512 KB

IGNORED_DIRS = {
    ".git",
    ".next",
    ".nuxt",
    ".pytest_cache",
    ".ruff_cache",
    ".svelte-kit",
    ".turbo",
    ".venv",
    "__pycache__",
    "build",
    "coverage",
    "dist",
    "node_modules",
    "out",
    "venv",
    "vendor",
}

BINARY_EXTENSIONS = {
    ".7z",
    ".avi",
    ".bin",
    ".bmp",
    ".class",
    ".db",
    ".dll",
    ".dylib",
    ".eot",
    ".exe",
    ".gif",
    ".gz",
    ".ico",
    ".jar",
    ".jpeg",
    ".jpg",
    ".mov",
    ".mp3",
    ".mp4",
    ".o",
    ".otf",
    ".pdf",
    ".png",
    ".pyc",
    ".pyo",
    ".so",
    ".sqlite",
    ".tar",
    ".ttf",
    ".wasm",
    ".wav",
    ".webm",
    ".webp",
    ".whl",
    ".woff",
    ".woff2",
    ".zip",
}

MINIFIED_SUFFIXES = (".min.js", ".min.css", ".bundle.js", ".js.map", ".css.map")


@dataclass(frozen=True, slots=True)
class ScannedFile:
    """Metadata for a source/config file selected for security scanning."""

    rel_path: str
    abs_path: Path
    size_bytes: int


def is_dotenv_filename(filename: str) -> bool:
    """Return True if filename is a dotenv file that should still be inspected as text."""
    return filename.lower().startswith(".env")


def is_excluded_asset(rel_parts: tuple[str, ...] | list[str]) -> bool:
    """Return True if rel_parts belongs to an ignored directory or non-scannable asset type."""
    if not rel_parts:
        return False
    if any(part in IGNORED_DIRS for part in rel_parts[:-1]):
        return True

    name_lower = rel_parts[-1].lower()
    if is_dotenv_filename(name_lower):
        return False

    if any(name_lower.endswith(suffix) for suffix in MINIFIED_SUFFIXES):
        return True

    return Path(name_lower).suffix.lower() in BINARY_EXTENSIONS


def _is_binary_content(path: Path) -> bool:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return True

    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            return True
        sample = os.read(fd, 1024)
        return b"\x00" in sample
    except OSError:
        return True
    finally:
        os.close(fd)


def _should_skip_file(path: Path, size_bytes: int, max_file_bytes: int) -> bool:
    if path.is_symlink():
        return True
    if size_bytes > max_file_bytes:
        return True

    name_lower = path.name.lower()
    if not is_dotenv_filename(name_lower):
        if any(name_lower.endswith(suffix) for suffix in MINIFIED_SUFFIXES):
            return True

        if path.suffix.lower() in BINARY_EXTENSIONS:
            return True

    return _is_binary_content(path)


def walk_source_files(
    root_dir: Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_SCAN_FILE_BYTES,
) -> list[ScannedFile]:
    """Walk root_dir deterministically, skipping ignored dirs, binaries, and minified files."""
    resolved_root = root_dir.resolve()
    collected: list[ScannedFile] = []

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        current_dir = Path(dirpath)

        for filename in sorted(filenames):
            candidate = current_dir / filename
            try:
                file_stat = candidate.lstat()
            except OSError:
                continue

            if not stat.S_ISREG(file_stat.st_mode):
                continue

            size_bytes = file_stat.st_size
            if _should_skip_file(candidate, size_bytes, max_file_bytes):
                continue

            rel_path = candidate.relative_to(resolved_root).as_posix()
            collected.append(
                ScannedFile(rel_path=rel_path, abs_path=candidate, size_bytes=size_bytes)
            )

    collected.sort(key=lambda item: item.rel_path)
    return collected
