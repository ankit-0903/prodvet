import gzip
import shutil
import tarfile
import tempfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

import httpx

from app.schemas import validate_git_ref, validate_github_owner, validate_github_repo
from app.walker import is_excluded_asset

DEFAULT_MAX_ARCHIVE_BYTES = 50 * 1024 * 1024  # 50 MB
DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_MEMBER_BYTES = 2 * 1024 * 1024  # 2 MB per extracted file
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_REDIRECTS = 5

_ALLOWED_HOSTS = {"github.com", "api.github.com", "codeload.github.com"}
_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}


class ArchiveFetchError(Exception):
    """Base error raised when fetching or extracting a repository archive fails."""


class ArchiveTooLargeError(ArchiveFetchError):
    """Raised when the archive or an extracted member exceeds configured bounds."""


class UnsafeArchiveError(ArchiveFetchError):
    """Raised when an archive contains traversal paths, symlinks, or unsafe entries."""


class ArchiveTimeoutError(ArchiveFetchError):
    """Raised when fetching the archive from GitHub times out."""


def _is_allowed_github_host(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    return host in _ALLOWED_HOSTS or host.endswith(".githubusercontent.com")


def _strip_github_prefix(member_name: str, strip_top_dir: bool) -> PurePosixPath | None:
    if "\x00" in member_name or ":" in member_name or "\\" in member_name:
        raise UnsafeArchiveError(f"Unsafe archive entry path: {member_name!r}")

    normalized = member_name.lstrip("/")
    if not normalized or normalized == ".":
        return None

    parts = [p for p in normalized.split("/") if p]
    if not parts:
        return None
    if any(part in {".", ".."} for part in parts):
        raise UnsafeArchiveError(f"Path traversal detected in archive entry: {member_name!r}")

    if strip_top_dir:
        parts = parts[1:]
        if not parts:
            return None

    return PurePosixPath(*parts)


def extract_tarball_safely(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    strip_top_dir: bool = True,
) -> int:
    """Safely extract regular files from a gzipped tar archive into dest_dir."""
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    seen_files = 0
    extracted_files = 0

    try:
        with tarfile.open(archive_path, mode="r:gz") as tar:
            for member in tar:
                # Ignore PAX global/extended headers cleanly
                if member.type in {tarfile.XGLTYPE, tarfile.XHDTYPE}:
                    continue

                if member.issym() or member.islnk():
                    raise UnsafeArchiveError(
                        f"Refusing symlink/hardlink archive entry: {member.name!r}"
                    )

                if not (member.isfile() or member.isdir()):
                    raise UnsafeArchiveError(f"Unsupported special archive entry: {member.name!r}")

                rel_posix = _strip_github_prefix(member.name, strip_top_dir=strip_top_dir)
                if rel_posix is None:
                    continue

                target_path = (dest_root / Path(*rel_posix.parts)).resolve()
                if not target_path.is_relative_to(dest_root):
                    raise UnsafeArchiveError(
                        f"Archive entry escapes target directory: {member.name!r}"
                    )

                if member.isdir():
                    target_path.mkdir(parents=True, exist_ok=True)
                    continue

                seen_files += 1
                if seen_files > max_files:
                    raise ArchiveTooLargeError(f"Archive exceeds maximum file limit ({max_files})")

                excluded_asset = is_excluded_asset(rel_posix.parts)
                if member.size > max_member_bytes:
                    if excluded_asset:
                        continue
                    raise ArchiveTooLargeError(
                        f"Archive member {member.name!r} exceeds {max_member_bytes} bytes"
                    )

                source_file = tar.extractfile(member)
                if source_file is None:
                    continue

                target_path.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                try:
                    with source_file, target_path.open("wb") as out_file:
                        while True:
                            chunk = source_file.read(64 * 1024)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > max_member_bytes:
                                raise ArchiveTooLargeError(
                                    f"Archive member {member.name!r} exceeded "
                                    f"{max_member_bytes} bytes"
                                )
                            out_file.write(chunk)
                except ArchiveTooLargeError:
                    target_path.unlink(missing_ok=True)
                    if excluded_asset:
                        continue
                    raise

                extracted_files += 1
    except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
        raise ArchiveFetchError(f"Invalid tar.gz archive: {exc}") from exc

    return extracted_files


def fetch_github_tarball(
    owner: str,
    repo: str,
    ref: str,
    dest_dir: Path,
    *,
    github_token: str | None = None,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    client: httpx.Client | None = None,
) -> int:
    """Download and safely extract a GitHub repository tarball into dest_dir."""
    safe_owner = validate_github_owner(owner)
    safe_repo = validate_github_repo(repo)
    safe_ref = validate_git_ref(ref)
    tarball_url = f"https://api.github.com/repos/{safe_owner}/{safe_repo}/tarball/{safe_ref}"

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "prodvet-scanner",
    }
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    with tempfile.TemporaryDirectory(prefix="prodvet-dl-") as dl_dir:
        temp_archive = Path(dl_dir) / "archive.tar.gz"
        owns_client = client is None
        request_timeout = httpx.Timeout(timeout_seconds)
        http_client = client or httpx.Client(timeout=request_timeout)
        initial_host = urlparse(tarball_url).hostname
        current_url = tarball_url
        try:
            for _ in range(DEFAULT_MAX_REDIRECTS + 1):
                if not _is_allowed_github_host(current_url):
                    host = urlparse(current_url).hostname
                    raise UnsafeArchiveError(f"Redirected to untrusted host: {host!r}")

                current_host = urlparse(current_url).hostname
                req_headers = (
                    headers
                    if current_host == initial_host
                    else {k: v for k, v in headers.items() if k.lower() != "authorization"}
                )

                with http_client.stream(
                    "GET",
                    current_url,
                    headers=req_headers,
                    follow_redirects=False,
                    timeout=request_timeout,
                ) as response:
                    if response.status_code in _REDIRECT_STATUS_CODES:
                        location = response.headers.get("location")
                        if not location:
                            raise ArchiveFetchError(
                                f"GitHub redirect {response.status_code} missing Location header"
                            )
                        current_url = str(response.url.join(location))
                        continue

                    if response.status_code >= 400:
                        raise ArchiveFetchError(
                            f"GitHub archive download failed with status {response.status_code}"
                        )

                    content_length = response.headers.get("content-length")
                    if content_length and content_length.isdigit():
                        if int(content_length) > max_archive_bytes:
                            raise ArchiveTooLargeError(
                                f"Archive Content-Length exceeds {max_archive_bytes} bytes"
                            )

                    downloaded = 0
                    with temp_archive.open("wb") as archive_file:
                        for chunk in response.iter_bytes(chunk_size=64 * 1024):
                            downloaded += len(chunk)
                            if downloaded > max_archive_bytes:
                                raise ArchiveTooLargeError(
                                    f"Archive download exceeded {max_archive_bytes} bytes"
                                )
                            archive_file.write(chunk)
                    break
            else:
                raise ArchiveFetchError("Too many redirects while downloading repository archive")
        except httpx.TimeoutException as exc:
            raise ArchiveTimeoutError("Timed out downloading repository archive") from exc
        except httpx.HTTPError as exc:
            raise ArchiveFetchError(f"HTTP error fetching archive: {exc}") from exc
        finally:
            if owns_client:
                http_client.close()

        return extract_tarball_safely(
            temp_archive,
            dest_dir,
            max_files=max_files,
            max_member_bytes=max_member_bytes,
            strip_top_dir=True,
        )


@contextmanager
def temporary_repo_checkout(
    owner: str,
    repo: str,
    ref: str = "main",
    *,
    github_token: str | None = None,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    client: httpx.Client | None = None,
) -> Iterator[Path]:
    """Download a GitHub tarball into an isolated temporary directory and clean up on exit."""
    temp_dir = Path(tempfile.mkdtemp(prefix="prodvet-repo-"))
    try:
        fetch_github_tarball(
            owner,
            repo,
            ref,
            temp_dir,
            github_token=github_token,
            max_archive_bytes=max_archive_bytes,
            max_files=max_files,
            timeout_seconds=timeout_seconds,
            client=client,
        )
        yield temp_dir
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
