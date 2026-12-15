#!/usr/bin/env python3
"""Check the MiXplorer manifest, download a newer APK, and verify it.

The manifest polling logic is the same logic used by the MiXplorer support in
storerise's bot.py: the manifest is not parsed as strict JSON because the
upstream file has shipped with syntax errors before.  The fields we need are
extracted with regexes, and addon entries are ignored by looking only at the
main block before the `"addons"` key.
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TypeVar


MANIFEST_URL = "https://mixplorer.com/latest?h=19504039"

# Same browser-like user agent the bot uses for the manifest request.
USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# One initial attempt plus up to three retries.
MAX_ATTEMPTS = 4

CHECKSUM_LENGTHS = {
    "md5": 32,
    "sha1": 40,
    "sha256": 64,
    "sha384": 96,
    "sha512": 128,
}

T = TypeVar("T")


class ReleaseCheckError(RuntimeError):
    """A failure that should stop the release run."""


@dataclass(frozen=True)
class Manifest:
    version: str
    build: int
    drive_url: str | None
    filename: str | None
    checksums: dict[str, str]


def with_retries(label: str, operation: Callable[[], T]) -> T:
    """Run an operation, retrying transient failures up to three times."""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            return operation()
        except Exception as exc:  # gdown raises several exception types
            if attempt == MAX_ATTEMPTS:
                raise ReleaseCheckError(
                    f"{label} failed after {MAX_ATTEMPTS} attempts: {exc}"
                ) from exc

            delay = min(2**attempt, 30)
            print(
                f"{label} failed (attempt {attempt}/{MAX_ATTEMPTS}): {exc}. "
                f"Retrying in {delay}s...",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(delay)

    raise AssertionError("unreachable")


def fetch_manifest(url: str) -> str:
    """Fetch the manifest, decoding it the same way as the bot."""

    def operation() -> str:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            if getattr(response, "status", 200) != 200:
                raise ReleaseCheckError(
                    f"MiXplorer manifest returned HTTP {response.status}"
                )
            # The server does not declare a charset.
            return response.read().decode("utf-8", errors="replace")

    return with_retries("Fetch MiXplorer manifest", operation)


def parse_manifest(text: str) -> Manifest:
    """Extract the main MiXplorer fields using the bot's loose regex logic."""
    head = text.split('"addons"', 1)[0]

    version_match = re.search(r'"version"\s*:\s*"?([0-9][\w.\-]*)', head)
    build_match = re.search(r'"build"\s*:\s*"?(\d+)', head)
    if not version_match or not build_match:
        raise ReleaseCheckError(
            "Could not find version/build in the MiXplorer manifest"
        )

    drive_match = re.search(r'"drive"\s*:\s*"([^"]+)"', head)
    filename_match = re.search(r'"filename"\s*:\s*"([^"]+)"', head)

    return Manifest(
        version=version_match.group(1),
        build=int(build_match.group(1)),
        drive_url=drive_match.group(1) if drive_match else None,
        filename=filename_match.group(1) if filename_match else None,
        checksums=_extract_checksums(head),
    )


def _extract_checksums(head: str) -> dict[str, str]:
    """Return the checksum strings from the main block's checksums object."""
    block_match = re.search(r'"checksums"\s*:\s*\{(.*?)\}', head, re.DOTALL)
    if not block_match:
        return {}
    return {
        name: value
        for name, value in re.findall(
            r'"([^"]+)"\s*:\s*"([^"]*)"', block_match.group(1)
        )
    }


def build_from_release_tag(tag: str) -> int:
    """Extract the B<build> suffix from a release tag such as v6.72.0_B26121320."""
    match = re.fullmatch(r"v.+_B(\d+)", tag.strip())
    if not match:
        raise ReleaseCheckError(
            f"Latest release tag {tag!r} does not match v<version>_B<build>"
        )
    return int(match.group(1))


def validate_tag(tag: str) -> None:
    if not re.fullmatch(r"v[0-9A-Za-z._-]+_B[0-9]+", tag):
        raise ReleaseCheckError(f"Refusing to use unsafe release tag {tag!r}")
    if ".." in tag or tag.endswith(".") or tag.endswith(".lock") or "@{" in tag:
        raise ReleaseCheckError(f"Refusing to use unsafe release tag {tag!r}")


def validate_drive_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() not in {"drive.google.com", "www.drive.google.com"}
        or "/drive/folders/" not in parsed.path
    ):
        raise ReleaseCheckError(
            f"Manifest drive field is not a Google Drive folder URL: {url!r}"
        )


def validate_filename(filename: str) -> None:
    if (
        not filename
        or filename in {".", ".."}
        or filename != os.path.basename(filename)
        or any(separator in filename for separator in ("/", "\\", "\x00"))
        or any(ord(character) < 32 or ord(character) == 127 for character in filename)
        or not filename.lower().endswith(".apk")
    ):
        raise ReleaseCheckError(f"Refusing to use unsafe APK filename {filename!r}")


def normalize_checksum_name(name: str) -> str:
    return name.strip().lower().replace("-", "").replace("_", "")


def prepare_checksums(raw_checksums: dict[str, str]) -> dict[str, str]:
    """Normalise and validate all recognised manifest checksums."""
    checksums: dict[str, str] = {}
    ignored: list[str] = []

    for raw_name, raw_value in raw_checksums.items():
        name = normalize_checksum_name(raw_name)
        if name not in CHECKSUM_LENGTHS:
            ignored.append(raw_name)
            continue

        value = (raw_value or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F]+", value):
            raise ReleaseCheckError(
                f"Manifest checksum {raw_name!r} is not a valid hexadecimal digest"
            )
        expected_length = CHECKSUM_LENGTHS[name]
        if len(value) != expected_length:
            raise ReleaseCheckError(
                f"Manifest checksum {raw_name!r} has length {len(value)}, "
                f"expected {expected_length}"
            )
        if name in checksums and checksums[name] != value.lower():
            raise ReleaseCheckError(
                f"Manifest contains conflicting checksums for {name!r}"
            )
        checksums[name] = value.lower()

    if ignored:
        print(
            "Ignoring unrecognised checksum field(s): " + ", ".join(ignored),
            file=sys.stderr,
        )
    if not checksums:
        raise ReleaseCheckError(
            "Manifest contains no recognisable checksums; refusing to release "
            "an unverified APK"
        )
    return checksums


def _import_gdown() -> Any:
    try:
        import gdown  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ReleaseCheckError(
            "gdown is not installed; install it before running this script"
        ) from exc
    return gdown


def find_drive_file(drive_url: str, filename: str) -> Any:
    """Recursively list the manifest's Drive folder and find the exact filename."""
    gdown = _import_gdown()

    def list_folder() -> Any:
        return gdown.download_folder(
            url=drive_url,
            skip_download=True,
            quiet=True,
            use_cookies=False,
            timeout=(30, 60),
        )

    entries = with_retries("List MiXplorer Google Drive folder", list_folder)
    matches = [
        entry
        for entry in entries
        if getattr(entry, "path", None) is not None
        and os.path.basename(str(entry.path)) == filename
    ]
    if not matches:
        raise ReleaseCheckError(
            f"Could not find {filename!r} anywhere in the MiXplorer Drive folder"
        )
    if len(matches) > 1:
        paths = ", ".join(str(entry.path) for entry in matches)
        raise ReleaseCheckError(
            f"Found multiple Drive files named {filename!r}: {paths}"
        )
    return matches[0]


def _remove_partial_files(workdir: Path, filename: str) -> None:
    if (workdir / filename).exists():
        (workdir / filename).unlink()
    for entry in workdir.iterdir():
        if entry.name.startswith(filename) and entry.name.endswith(".part"):
            entry.unlink()


def verify_checksums(path: Path, checksums: dict[str, str]) -> None:
    hashers = {name: hashlib.new(name) for name in checksums}
    with path.open("rb") as apk_file:
        for chunk in iter(lambda: apk_file.read(1024 * 1024), b""):
            for hasher in hashers.values():
                hasher.update(chunk)

    failures = []
    for name, expected in sorted(checksums.items()):
        actual = hashers[name].hexdigest().lower()
        if actual != expected.lower():
            failures.append(f"{name}: expected {expected}, got {actual}")

    if failures:
        raise ReleaseCheckError(
            f"Checksum mismatch for {path.name}: " + "; ".join(failures)
        )


def download_and_verify(
    drive_file: Any, filename: str, checksums: dict[str, str]
) -> Path:
    """Download the exact APK, retrying network and checksum failures."""
    gdown = _import_gdown()
    base_dir = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir())
    workdir = base_dir / f"mixplorer-{uuid.uuid4().hex}"
    workdir.mkdir()
    destination = workdir / filename

    def operation() -> None:
        _remove_partial_files(workdir, filename)
        gdown.download(
            id=drive_file.id,
            output=str(destination),
            quiet=True,
            use_cookies=False,
            timeout=(30, 120),
            retries=0,
        )
        if not destination.is_file() or destination.stat().st_size == 0:
            raise ReleaseCheckError(
                f"Downloaded APK is missing or empty: {destination}"
            )
        verify_checksums(destination, checksums)

    try:
        with_retries(f"Download {filename} and verify checksums", operation)
    except ReleaseCheckError:
        _remove_partial_files(workdir, filename)
        raise

    return destination


def set_outputs(values: dict[str, str]) -> None:
    """Write single-line GitHub Actions step outputs."""
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as output_file:
            for key, value in values.items():
                if "\n" in value or "\r" in value:
                    raise ReleaseCheckError(f"Output {key!r} contains a newline")
                output_file.write(f"{key}={value}\n")
    else:
        for key, value in values.items():
            print(f"{key}={value}")


def main() -> int:
    try:
        latest_release_tag = os.environ.get("LATEST_RELEASE_TAG", "").strip()
        if not latest_release_tag:
            raise ReleaseCheckError("LATEST_RELEASE_TAG is not set")

        manifest_url = os.environ.get("MIXPLORER_URL", MANIFEST_URL).strip()
        if not manifest_url:
            raise ReleaseCheckError("MIXPLORER_URL is empty")

        manifest = parse_manifest(fetch_manifest(manifest_url))
        latest_build = build_from_release_tag(latest_release_tag)
        target_tag = f"v{manifest.version}_B{manifest.build}"

        print(
            f"MiXplorer manifest: v{manifest.version} (B{manifest.build}); "
            f"latest GitHub release: {latest_release_tag}"
        )

        if manifest.build <= latest_build:
            print(
                f"Manifest build {manifest.build} is not newer than "
                f"release build {latest_build}; nothing to do."
            )
            set_outputs(
                {
                    "update": "false",
                    "tag": target_tag,
                    "version": manifest.version,
                    "build": str(manifest.build),
                    "latest_build": str(latest_build),
                }
            )
            return 0

        # Everything below is required only when publishing a new release.
        validate_tag(target_tag)
        if manifest.drive_url is None:
            raise ReleaseCheckError(
                "MiXplorer manifest does not contain a drive folder URL"
            )
        validate_drive_url(manifest.drive_url)
        if manifest.filename is None:
            raise ReleaseCheckError(
                "MiXplorer manifest does not contain a filename"
            )
        validate_filename(manifest.filename)
        checksums = prepare_checksums(manifest.checksums)

        drive_file = find_drive_file(manifest.drive_url, manifest.filename)
        print(f"Found {manifest.filename!r} in the Drive folder")

        asset_path = download_and_verify(
            drive_file, manifest.filename, checksums
        )
        print(
            f"Downloaded and verified {manifest.filename} using "
            + ", ".join(sorted(checksums))
        )
        print(f"Release tag would be {target_tag}")

        set_outputs(
            {
                "update": "true",
                "tag": target_tag,
                "version": manifest.version,
                "build": str(manifest.build),
                "latest_build": str(latest_build),
                "asset_path": str(asset_path),
                "asset_name": manifest.filename,
            }
        )
        return 0
    except ReleaseCheckError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
