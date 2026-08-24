# SPDX-License-Identifier: MIT
# Copyright (c) 2026 EoS Project

"""Unit tests for package archive extraction and path safety."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from ebuild.packages.fetcher import FetchError, PackageFetcher


def _write_targz(path: Path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def _write_zip(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)


@pytest.fixture
def fetcher(tmp_path: Path) -> PackageFetcher:
    return PackageFetcher(tmp_path / "downloads")


def test_extract_targz_safe_member(fetcher: PackageFetcher, tmp_path: Path) -> None:
    archive = tmp_path / "pkg.tar.gz"
    dest = tmp_path / "out"
    _write_targz(archive, {"pkg/readme.txt": b"ok"})

    fetcher._extract(archive, dest)

    assert (dest / "pkg" / "readme.txt").read_bytes() == b"ok"


def test_extract_zip_safe_member(fetcher: PackageFetcher, tmp_path: Path) -> None:
    archive = tmp_path / "pkg.zip"
    dest = tmp_path / "out"
    _write_zip(archive, {"pkg/readme.txt": b"ok"})

    fetcher._extract(archive, dest)

    assert (dest / "pkg" / "readme.txt").read_bytes() == b"ok"


def test_zip_rejects_parent_traversal(fetcher: PackageFetcher, tmp_path: Path) -> None:
    archive = tmp_path / "evil.zip"
    dest = tmp_path / "out"
    _write_zip(archive, {"../escaped.txt": b"nope"})

    with pytest.raises(FetchError, match="path traversal"):
        fetcher._extract(archive, dest)
    assert not (tmp_path / "escaped.txt").exists()


def test_zip_rejects_prefix_collision(fetcher: PackageFetcher, tmp_path: Path) -> None:
    """A destination of .../foo must not accept a member that lands in .../foobar."""
    archive = tmp_path / "evil.zip"
    dest = tmp_path / "foo"
    dest.mkdir()
    _write_zip(archive, {"../foobar/pwned.txt": b"nope"})

    with pytest.raises(FetchError, match="path traversal"):
        fetcher._extract(archive, dest)
    assert not (tmp_path / "foobar" / "pwned.txt").exists()


def test_tar_rejects_parent_traversal(fetcher: PackageFetcher, tmp_path: Path) -> None:
    archive = tmp_path / "evil.tar.gz"
    dest = tmp_path / "out"
    _write_targz(archive, {"../escaped.txt": b"nope"})

    with pytest.raises(FetchError, match="path traversal"):
        fetcher._extract(archive, dest)
    assert not (tmp_path / "escaped.txt").exists()


def test_is_within_directory_rejects_prefix_collision(tmp_path: Path) -> None:
    foo = tmp_path / "foo"
    foobar = tmp_path / "foobar"
    foo.mkdir()
    foobar.mkdir()
    assert PackageFetcher._is_within_directory(foo / "a.txt", foo)
    assert not PackageFetcher._is_within_directory(foobar / "a.txt", foo)
