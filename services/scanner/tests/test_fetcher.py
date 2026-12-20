import io
import tarfile
from pathlib import Path

import httpx
import pytest

from app.fetcher import (
    ArchiveFetchError,
    ArchiveTimeoutError,
    ArchiveTooLargeError,
    UnsafeArchiveError,
    extract_tarball_safely,
    fetch_github_tarball,
    temporary_repo_checkout,
)


def _build_tar_bytes(entries: list[tuple[str, bytes | None, int | None]]) -> bytes:
    """Create an in-memory .tar.gz archive from (name, content, tar_type) tuples."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content, entry_type in entries:
            info = tarfile.TarInfo(name=name)
            if entry_type == tarfile.SYMTYPE:
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
            elif entry_type == tarfile.LNKTYPE:
                info.type = tarfile.LNKTYPE
                info.linkname = "owner-repo-sha/README.md"
            elif content is None:
                info.type = tarfile.DIRTYPE
            else:
                info.size = len(content)
            tar.addfile(info, io.BytesIO(content) if content is not None else None)
    return buf.getvalue()


def test_extract_tarball_safely_strips_github_prefix(tmp_path: Path) -> None:
    archive_bytes = _build_tar_bytes(
        [
            ("ankit-prodvet-abc123/", None, None),
            ("ankit-prodvet-abc123/README.md", b"# ProdVet\n", None),
            ("ankit-prodvet-abc123/src/app.py", b"print('ok')\n", None),
        ]
    )
    archive_file = tmp_path / "repo.tar.gz"
    archive_file.write_bytes(archive_bytes)
    out_dir = tmp_path / "extracted"

    count = extract_tarball_safely(archive_file, out_dir)

    assert count == 2
    assert (out_dir / "README.md").read_text(encoding="utf-8") == "# ProdVet\n"
    assert (out_dir / "src" / "app.py").read_text(encoding="utf-8") == "print('ok')\n"


@pytest.mark.parametrize(
    "bad_entry",
    [
        ("ankit-prodvet-sha/../../evil.txt", b"pwn", None),
        ("../outside.txt", b"pwn", None),
        (r"ankit-prodvet-sha/src\app.py", b"pwn", None),
        ("ankit-prodvet-sha/link", b"", tarfile.SYMTYPE),
        ("ankit-prodvet-sha/hardlink", b"", tarfile.LNKTYPE),
    ],
)
def test_extract_tarball_rejects_traversal_and_links(
    tmp_path: Path, bad_entry: tuple[str, bytes, int | None]
) -> None:
    archive_file = tmp_path / "bad.tar.gz"
    archive_file.write_bytes(_build_tar_bytes([bad_entry]))

    with pytest.raises(UnsafeArchiveError):
        extract_tarball_safely(archive_file, tmp_path / "out")


def test_extract_tarball_enforces_file_count_and_member_size(tmp_path: Path) -> None:
    many_files = _build_tar_bytes([(f"root/file_{i}.txt", b"x", None) for i in range(4)])
    archive_many = tmp_path / "many.tar.gz"
    archive_many.write_bytes(many_files)
    with pytest.raises(ArchiveTooLargeError):
        extract_tarball_safely(archive_many, tmp_path / "out1", max_files=3)

    large_member = _build_tar_bytes([("root/big.txt", b"A" * 2048, None)])
    archive_big = tmp_path / "big.tar.gz"
    archive_big.write_bytes(large_member)
    with pytest.raises(ArchiveTooLargeError):
        extract_tarball_safely(archive_big, tmp_path / "out2", max_member_bytes=512)


def test_extract_tarball_skips_oversized_excluded_assets_and_wraps_truncated_gzip(
    tmp_path: Path,
) -> None:
    mixed = _build_tar_bytes(
        [
            ("root/dist/app.min.js", b"a" * 2048, None),
            ("root/assets/logo.png", b"b" * 2048, None),
            ("root/src/app.py", b"print('ok')\n", None),
        ]
    )
    archive_mixed = tmp_path / "mixed.tar.gz"
    archive_mixed.write_bytes(mixed)
    out_mixed = tmp_path / "out_mixed"

    count = extract_tarball_safely(archive_mixed, out_mixed, max_member_bytes=512)

    assert count == 1
    assert (out_mixed / "src" / "app.py").read_text(encoding="utf-8") == "print('ok')\n"
    assert not (out_mixed / "dist" / "app.min.js").exists()

    # Truncate compressed archive mid-stream so gzip/tar raises EOFError or zlib.error
    valid = _build_tar_bytes(
        [
            ("root/src/a.py", bytes(range(256)) * 8, None),
            ("root/src/b.py", bytes(range(256)) * 8, None),
        ]
    )
    truncated = tmp_path / "truncated.tar.gz"
    truncated.write_bytes(valid[: len(valid) // 2])

    with pytest.raises(ArchiveFetchError):
        extract_tarball_safely(truncated, tmp_path / "out_trunc")


def test_fetch_github_tarball_handles_redirect_on_default_client_and_enforces_timeout(
    tmp_path: Path,
) -> None:
    archive_bytes = _build_tar_bytes([("ankit-prodvet-sha/src/main.py", b"x = 1\n", None)])
    observed_hosts: list[str] = []

    def codeload_handler(request: httpx.Request) -> httpx.Response:
        observed_hosts.append(request.url.host)
        timeout_ext = request.extensions.get("timeout", {})
        assert timeout_ext.get("read") == 5.0

        if request.url.host == "api.github.com":
            assert request.headers.get("Authorization") == "Bearer ghp_secret"
            # Even with an oversized redirect body, manual redirect must not buffer/count it
            return httpx.Response(
                302,
                headers={"Location": "https://codeload.github.com/ankit-0903/prodvet/tar.gz/main"},
                content=b"R" * 4096,
            )

        assert request.url.host == "codeload.github.com"
        assert "authorization" not in {k.lower() for k in request.headers}
        return httpx.Response(200, content=archive_bytes)

    # Injected client has follow_redirects=False (default) and timeout=None
    borrowed_client = httpx.Client(
        transport=httpx.MockTransport(codeload_handler),
        timeout=None,
    )
    count = fetch_github_tarball(
        "ankit-0903",
        "prodvet",
        "main",
        tmp_path,
        github_token="ghp_secret",
        max_archive_bytes=1024,
        timeout_seconds=5.0,
        client=borrowed_client,
    )

    assert count == 1
    assert observed_hosts == ["api.github.com", "codeload.github.com"]
    assert (tmp_path / "src" / "main.py").read_text(encoding="utf-8") == "x = 1\n"


def test_fetch_github_tarball_streams_and_cleans_up(tmp_path: Path) -> None:
    archive_bytes = _build_tar_bytes([("ankit-prodvet-111/.env", b"SECRET=123\n", None)])

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Authorization") == "Bearer ghp_test"
        return httpx.Response(200, content=archive_bytes)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with temporary_repo_checkout(
        "ankit-0903",
        "prodvet",
        "main",
        github_token="ghp_test",
        client=client,
    ) as repo_dir:
        checkout_path = repo_dir
        assert (repo_dir / ".env").read_text(encoding="utf-8") == "SECRET=123\n"

    assert not checkout_path.exists()


def test_fetch_github_tarball_rejects_untrusted_redirect_oversized_http_and_timeout(
    tmp_path: Path,
) -> None:
    # Untrusted redirect target
    def redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"Location": "https://evil.example.com/x.tgz"})
        return httpx.Response(200, content=b"bad")

    redirect_client = httpx.Client(
        transport=httpx.MockTransport(redirect_handler), follow_redirects=True
    )
    with pytest.raises(UnsafeArchiveError):
        fetch_github_tarball("ankit-0903", "prodvet", "main", tmp_path, client=redirect_client)

    # Oversized archive header
    oversized_client = httpx.Client(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, headers={"content-length": "999999"}, content=b"x")
        )
    )
    with pytest.raises(ArchiveTooLargeError):
        fetch_github_tarball(
            "ankit-0903",
            "prodvet",
            "main",
            tmp_path,
            max_archive_bytes=1024,
            client=oversized_client,
        )

    # HTTP 404
    not_found_client = httpx.Client(transport=httpx.MockTransport(lambda _req: httpx.Response(404)))
    with pytest.raises(ArchiveFetchError):
        fetch_github_tarball("ankit-0903", "prodvet", "main", tmp_path, client=not_found_client)

    # Timeout
    def timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    timeout_client = httpx.Client(transport=httpx.MockTransport(timeout_handler))
    with pytest.raises(ArchiveTimeoutError):
        fetch_github_tarball("ankit-0903", "prodvet", "main", tmp_path, client=timeout_client)
