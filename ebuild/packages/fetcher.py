# SPDX-License-Identifier: MIT
# Copyright (c) 2026 EoS Project

"""Package fetcher — downloads, verifies, and extracts source archives.

Handles HTTP/HTTPS downloads, SHA-256 checksum verification, and
tar/zip extraction into the package cache directory.
"""

from __future__ import annotations

import hashlib
import tarfile
import zipfile
from pathlib import Path
from urllib.request import urlretrieve

from ebuild.packages.recipe import PackageRecipe


class FetchError(Exception):
    """Raised when a package cannot be fetched or verified."""


class PackageFetcher:
    """Downloads and extracts package source archives.

    Downloads are cached so repeated builds don't re-download.
    Checksums are verified to ensure integrity.
    """

    def __init__(self, download_dir: str | Path) -> None:
        self.download_dir = Path(download_dir)
        self.download_dir.mkdir(parents=True, exist_ok=True)

    def fetch(self, recipe: PackageRecipe, extract_to: str | Path) -> Path:
        """Fetch a package: download archive, verify checksum, extract.

        Args:
            recipe: The package recipe describing what to fetch.
            extract_to: Directory to extract source into.

        Returns:
            Path to the extracted source directory.

        Raises:
            FetchError: If download or verification fails.
        """
        archive_path = self._download(recipe)
        if recipe.checksum:
            self._verify_checksum(archive_path, recipe.checksum)
        extract_path = Path(extract_to)
        self._extract(archive_path, extract_path)
        return extract_path

    def _download(self, recipe: PackageRecipe) -> Path:
        """Download the source archive if not already cached."""
        if not recipe.url:
            raise FetchError(f"No URL specified for package {recipe.name}")
        if not recipe.url.startswith(("http://", "https://")):
            raise FetchError(
                f"Invalid URL scheme for {recipe.name}: {recipe.url} "
                f"(only http:// and https:// are allowed)"
            )

        filename = self._archive_filename(recipe)
        if not filename:
            raise FetchError(f"Could not derive filename from URL: {recipe.url}")
        archive_path = self.download_dir / filename

        if archive_path.exists():
            return archive_path

        try:
            urlretrieve(recipe.url, str(archive_path))
        except Exception as e:
            archive_path.unlink(missing_ok=True)
            raise FetchError(
                f"Failed to download {recipe.name} v{recipe.version} "
                f"from {recipe.url}: {e}"
            )

        return archive_path

    def _verify_checksum(self, archive_path: Path, checksum: str) -> None:
        """Verify SHA-256 checksum of a downloaded archive."""
        expected = checksum
        if expected.startswith("sha256:"):
            expected = expected[7:]

        sha256 = hashlib.sha256()
        with open(archive_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)

        actual = sha256.hexdigest()
        if actual != expected:
            raise FetchError(
                f"Checksum mismatch for {archive_path.name}:\n"
                f"  expected: {expected}\n"
                f"  actual:   {actual}"
            )

    @staticmethod
    def _is_within_directory(path: Path, directory: Path) -> bool:
        """Return True if *path* resolves inside *directory*.

        Uses Path.relative_to rather than a string prefix check so that
        ``/tmp/foobar`` is not treated as inside ``/tmp/foo``.
        """
        try:
            path.resolve().relative_to(directory.resolve())
            return True
        except ValueError:
            return False

    def _assert_safe_member(self, member: str, extract_to: Path) -> None:
        """Reject archive members that would extract outside *extract_to*."""
        dest = extract_to.resolve()
        candidate = Path(member)
        if candidate.is_absolute() or not self._is_within_directory(
            dest / member, dest
        ):
            raise FetchError(f"Archive path traversal detected: {member}")

    def _extract_tar(self, archive_path: Path, extract_to: Path, mode: str) -> None:
        """Extract a tar archive with a data filter when the runtime supports it.

        ``filter=`` was added in Python 3.12. CI and ``requires-python``
        include 3.8–3.11, so older interpreters fall back to a manual
        path-safety walk that still rejects tar-slip members.
        """
        with tarfile.open(archive_path, mode) as tar:
            for member in tar.getmembers():
                self._assert_safe_member(member.name, extract_to)
            if hasattr(tarfile, "data_filter"):
                tar.extractall(extract_to, filter="data")
            else:
                tar.extractall(extract_to)

    def _extract(self, archive_path: Path, extract_to: Path) -> None:
        """Extract a tar.gz, tar.bz2, tar.xz, or .zip archive."""
        extract_to.mkdir(parents=True, exist_ok=True)

        name = archive_path.name.lower()
        try:
            if name.endswith((".tar.gz", ".tgz")):
                self._extract_tar(archive_path, extract_to, "r:gz")
            elif name.endswith((".tar.bz2", ".tbz2")):
                self._extract_tar(archive_path, extract_to, "r:bz2")
            elif name.endswith((".tar.xz", ".txz")):
                self._extract_tar(archive_path, extract_to, "r:xz")
            elif name.endswith(".zip"):
                with zipfile.ZipFile(archive_path, "r") as zf:
                    for member in zf.namelist():
                        self._assert_safe_member(member, extract_to)
                    zf.extractall(extract_to)
            else:
                raise FetchError(f"Unsupported archive format: {archive_path.name}")
        except FetchError:
            raise
        except (tarfile.TarError, zipfile.BadZipFile) as e:
            raise FetchError(f"Failed to extract {archive_path.name}: {e}")

    def _archive_filename(self, recipe: PackageRecipe) -> str:
        """Derive archive filename from recipe URL."""
        url_path = recipe.url.rstrip("/")
        return url_path.split("/")[-1]

    def is_downloaded(self, recipe: PackageRecipe) -> bool:
        """Check if the archive is already downloaded."""
        filename = self._archive_filename(recipe)
        return (self.download_dir / filename).exists()
