import os
import stat
from pathlib import Path

import pytest

from app.walker import _is_binary_content, walk_source_files


def test_walk_source_files_filters_ignored_dirs_binaries_and_minified(
    tmp_path: Path,
) -> None:
    # Keep real source, config, and text .env* files (even with binary-like suffixes)
    (tmp_path / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("API_KEY=\n", encoding="utf-8")
    (tmp_path / ".env.db").write_text("DATABASE_URL=postgres://user@db/app\n", encoding="utf-8")
    (tmp_path / ".env.bin").write_bytes(b"\x00\x01binary-dotenv")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "index.ts").write_text("export const ok = true;\n", encoding="utf-8")
    (tmp_path / "src" / "vendor.min.js").write_text("!function(){}()", encoding="utf-8")
    (tmp_path / "src" / "index.js.map").write_text('{"version":3}', encoding="utf-8")
    (tmp_path / "src" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (tmp_path / "src" / "blob.dat").write_bytes(b"hello\x00world")
    (tmp_path / "src" / "huge.txt").write_text("A" * 1024, encoding="utf-8")

    # Ignored directories
    for ignored in [".git", "node_modules", ".venv", ".next", "dist"]:
        (tmp_path / ignored).mkdir()
        (tmp_path / ignored / "ignored.ts").write_text("const x = 1;\n", encoding="utf-8")

    scanned = walk_source_files(tmp_path, max_file_bytes=512)
    rel_paths = [item.rel_path for item in scanned]

    assert rel_paths == [".env", ".env.db", ".env.example", "src/index.ts"]


def test_is_binary_content_skips_non_regular_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fifo_like = tmp_path / "pipe"
    fifo_like.write_text("harmless", encoding="utf-8")

    real_fstat = os.fstat

    def fake_fstat(fd: int):  # type: ignore[no-untyped-def]
        st = real_fstat(fd)
        return type("FakeStat", (), {"st_mode": stat.S_IFIFO | 0o644, "st_size": st.st_size})()

    monkeypatch.setattr("app.walker.os.fstat", fake_fstat)

    assert _is_binary_content(fifo_like) is True
