from pathlib import Path

from app.walker import walk_source_files


def test_walk_source_files_filters_ignored_dirs_binaries_and_minified(
    tmp_path: Path,
) -> None:
    # Keep real source, config, and .env files
    (tmp_path / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("API_KEY=\n", encoding="utf-8")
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

    assert rel_paths == [".env", ".env.example", "src/index.ts"]
