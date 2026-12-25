#!/usr/bin/env python3
"""Reproducible, SHA-256-pinned Bitcoin Core 31.1.0 (310100) provisioner & verifier.

Provisions the official Bitcoin Core 31.1.0 release artifact for Linux x86_64 or
Windows x86_64 with strict two-layer SHA-256 verification (archive digest + extracted
`bitcoind` binary digest) and path-traversal-checked archive extraction.

On POSIX hosts (`os.name != "nt"`), after verifying `bitcoin-31.1/bin/bitcoind`
matches the pinned Linux x86_64 SHA-256, creates a clean relative compatibility
symlink `bitcoin-31.1/bin/bitcoind.exe -> bitcoind` so frozen historical test suites
(e.g., `bundle07` regtest tests) execute live on Linux CI without modifying any
frozen bundle file or suppressing any test.

Zero external pip dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DESTINATION = ROOT / ".deps" / "core31"

CORE_31_1_VERSION = "31.1.0"
CORE_31_1_VERSION_INT = 310100

CORE_31_1_ARTIFACTS: dict[str, dict[str, str]] = {
    "linux": {
        "platform": "linux",
        "arch": "x86_64",
        "url": "https://bitcoincore.org/bin/bitcoin-core-31.1/bitcoin-31.1-x86_64-linux-gnu.tar.gz",
        "archive_name": "bitcoin-31.1-x86_64-linux-gnu.tar.gz",
        "archive_format": "tar.gz",
        "archive_sha256": "b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e",
        "binary_relpath": "bitcoin-31.1/bin/bitcoind",
        "binary_sha256": "986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08",
        "posix_bridge_relpath": "bitcoin-31.1/bin/bitcoind.exe",
        "posix_bridge_target": "bitcoind",
    },
    "windows": {
        "platform": "windows",
        "arch": "x86_64",
        "url": "https://bitcoincore.org/bin/bitcoin-core-31.1/bitcoin-31.1-win64.zip",
        "archive_name": "bitcoin-31.1-win64.zip",
        "archive_format": "zip",
        "archive_sha256": "c99ef173471c58e6766d9eebd12e6c35349082eeed3939bc99eed58ef57db587",
        "binary_relpath": "bitcoin-31.1/bin/bitcoind.exe",
        "binary_sha256": "f79eeb94e1379986df9f7be4c78c8fc8e18dc9be64a31cbaa8acad249d3db77a",
    },
}

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


class Core31ProvisionError(RuntimeError):
    """Fail-closed exception raised when Bitcoin Core 31.1 verification or extraction fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 digest of a file using streaming 1 MiB reads."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def detect_platform(requested: str = "auto") -> str:
    """Resolve target artifact key (`linux` or `windows`) from `--platform`."""
    if requested in CORE_31_1_ARTIFACTS:
        return requested
    if requested != "auto":
        raise Core31ProvisionError("UNSUPPORTED_PLATFORM", f"unsupported platform selector: {requested!r}")

    if os.name == "nt" or sys.platform == "win32":
        return "windows"
    if sys.platform.startswith("linux"):
        machine = platform.machine().lower()
        if machine in {"x86_64", "amd64"}:
            return "linux"
        raise Core31ProvisionError("UNSUPPORTED_ARCH", f"pinned Core 31.1 Linux artifact is x86_64, got {machine!r}")
    raise Core31ProvisionError("UNSUPPORTED_OS", f"unsupported OS for pinned Core 31.1 artifacts: {sys.platform!r}")


def _validate_archive_member_path(raw_name: str, dest_resolved: Path) -> tuple[PurePosixPath, Path]:
    """Fail closed if an archive member attempts path traversal, absolute paths, or drive prefixes."""
    if not raw_name or "\x00" in raw_name:
        raise Core31ProvisionError("UNSAFE_ARCHIVE_MEMBER", f"empty or NUL member name: {raw_name!r}")
    if raw_name.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(raw_name):
        raise Core31ProvisionError("UNSAFE_ARCHIVE_PATH_ABSOLUTE", f"absolute or drive-qualified path: {raw_name!r}")

    normalized = raw_name.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part not in {"", "."}]
    if not parts:
        raise Core31ProvisionError("UNSAFE_ARCHIVE_MEMBER", f"degenerate member path: {raw_name!r}")
    if any(part == ".." or _DRIVE_PREFIX_RE.match(part) for part in parts):
        raise Core31ProvisionError("UNSAFE_ARCHIVE_PATH_TRAVERSAL", f"path traversal rejected: {raw_name!r}")

    rel_posix = PurePosixPath(*parts)
    if rel_posix.is_absolute():
        raise Core31ProvisionError("UNSAFE_ARCHIVE_PATH_ABSOLUTE", f"absolute posix path rejected: {raw_name!r}")

    target = (dest_resolved / Path(*parts)).resolve()
    try:
        target.relative_to(dest_resolved)
    except ValueError as exc:
        raise Core31ProvisionError("UNSAFE_ARCHIVE_PATH_ESCAPE", f"member escapes destination: {raw_name!r}") from exc
    return rel_posix, target


def safe_extract_zip(archive_path: Path, destination: Path) -> list[str]:
    """Safely extract a ZIP archive after validating every member against traversal and symlinks."""
    dest_resolved = destination.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []

    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        # Pass 1: validate ALL members before touching disk.
        validated: list[tuple[zipfile.ZipInfo, PurePosixPath, Path]] = []
        for info in infos:
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise Core31ProvisionError("UNSAFE_ARCHIVE_SYMLINK", f"zip symlink member rejected: {info.filename!r}")
            rel_posix, target = _validate_archive_member_path(info.filename, dest_resolved)
            validated.append((info, rel_posix, target))

        # Pass 2: extract validated entries safely.
        for info, rel_posix, target in validated:
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst, length=1 << 20)
            if os.name != "nt":
                unix_mode = (info.external_attr >> 16) & 0o777
                if unix_mode:
                    os.chmod(target, unix_mode)
            extracted.append(rel_posix.as_posix())

    return sorted(extracted)


def safe_extract_tar_gz(archive_path: Path, destination: Path) -> list[str]:
    """Safely extract a `.tar.gz` archive after validating all members, links, and modes."""
    dest_resolved = destination.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []

    with tarfile.open(archive_path, mode="r:gz") as tf:
        members = tf.getmembers()
        # Pass 1: validate EVERY member before extracting any bytes.
        validated: list[tuple[tarfile.TarInfo, PurePosixPath, Path]] = []
        for member in members:
            if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise Core31ProvisionError("UNSAFE_ARCHIVE_SPECIAL_FILE", f"special file rejected: {member.name!r}")
            if member.name in {".", "./"}:
                continue
            rel_posix, target = _validate_archive_member_path(member.name, dest_resolved)
            if member.issym() or member.islnk():
                linkname = member.linkname
                if not linkname or "\x00" in linkname or linkname.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(linkname):
                    raise Core31ProvisionError(
                        "UNSAFE_ARCHIVE_LINK_TARGET",
                        f"unsafe link target {linkname!r} for member {member.name!r}",
                    )
                link_norm = linkname.replace("\\", "/")
                link_target = (
                    (target.parent / Path(*link_norm.split("/"))).resolve()
                    if member.issym()
                    else (dest_resolved / Path(*link_norm.split("/"))).resolve()
                )
                try:
                    link_target.relative_to(dest_resolved)
                except ValueError as exc:
                    raise Core31ProvisionError(
                        "UNSAFE_ARCHIVE_LINK_ESCAPE",
                        f"link target {linkname!r} escapes destination for {member.name!r}",
                    ) from exc
            validated.append((member, rel_posix, target))

        # Pass 2: extract validated entries safely.
        for member, rel_posix, target in validated:
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.isfile():
                src = tf.extractfile(member)
                if src is None:
                    raise Core31ProvisionError("ARCHIVE_EXTRACT_ERROR", f"unable to read tar member: {member.name!r}")
                with src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=1 << 20)
                if os.name != "nt":
                    os.chmod(target, member.mode & 0o777)
                extracted.append(rel_posix.as_posix())
            elif member.issym():
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.symlink(member.linkname, target)
                extracted.append(rel_posix.as_posix())
            elif member.islnk():
                link_src = dest_resolved / Path(*member.linkname.replace("\\", "/").split("/"))
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.link(link_src, target)
                extracted.append(rel_posix.as_posix())
            else:
                raise Core31ProvisionError("UNSAFE_ARCHIVE_MEMBER_TYPE", f"unsupported tar member type: {member.name!r}")

    return sorted(extracted)


def ensure_posix_compat_bridge(destination: Path, platform_key: str) -> bool:
    """Create and verify `bitcoin-31.1/bin/bitcoind.exe -> bitcoind` symlink on POSIX hosts."""
    if os.name == "nt" or platform_key != "linux":
        return False

    spec = CORE_31_1_ARTIFACTS["linux"]
    binary_path = destination / spec["binary_relpath"]
    bridge_path = destination / spec["posix_bridge_relpath"]
    bridge_target = spec["posix_bridge_target"]

    if not binary_path.is_file():
        raise Core31ProvisionError("MISSING_BINARY", f"cannot bridge missing binary: {spec['binary_relpath']}")
    actual_sha = sha256_file(binary_path)
    if actual_sha != spec["binary_sha256"]:
        raise Core31ProvisionError(
            "BINARY_SHA256_MISMATCH",
            f"refusing to bridge unverified bitcoind: got {actual_sha}, expected {spec['binary_sha256']}",
        )

    current_mode = binary_path.stat().st_mode
    if not (current_mode & stat.S_IXUSR):
        os.chmod(binary_path, current_mode | 0o755)

    if bridge_path.is_symlink():
        if os.readlink(bridge_path) != bridge_target:
            bridge_path.unlink()
            os.symlink(bridge_target, bridge_path)
    elif bridge_path.exists():
        raise Core31ProvisionError(
            "POSIX_BRIDGE_CONFLICT",
            f"non-symlink file already exists at {spec['posix_bridge_relpath']}; refusing overwrite",
        )
    else:
        os.symlink(bridge_target, bridge_path)

    if bridge_path.resolve() != binary_path.resolve():
        raise Core31ProvisionError("POSIX_BRIDGE_TARGET_MISMATCH", "bitcoind.exe symlink does not resolve to bitcoind")
    if sha256_file(bridge_path) != spec["binary_sha256"]:
        raise Core31ProvisionError("POSIX_BRIDGE_SHA256_MISMATCH", "bridged bitcoind.exe digest mismatch")
    return True


def verify_provisioned_core31(
    destination: Path,
    platform_key: str,
    *,
    require_posix_bridge: bool | None = None,
) -> dict[str, Any]:
    """Strictly verify already-provisioned Bitcoin Core 31.1 binary offline (fail closed)."""
    if platform_key not in CORE_31_1_ARTIFACTS:
        raise Core31ProvisionError("UNSUPPORTED_PLATFORM", f"unknown platform key: {platform_key!r}")
    spec = CORE_31_1_ARTIFACTS[platform_key]
    dest = Path(destination).resolve()
    binary_path = dest / spec["binary_relpath"]

    if not binary_path.is_file():
        raise Core31ProvisionError("MISSING_BINARY", f"pinned Core 31.1 binary missing: {spec['binary_relpath']}")

    actual_sha = sha256_file(binary_path)
    if actual_sha != spec["binary_sha256"]:
        raise Core31ProvisionError(
            "BINARY_SHA256_MISMATCH",
            f"SHA-256 mismatch for {spec['binary_relpath']}: got {actual_sha}, expected {spec['binary_sha256']}",
        )

    if os.name != "nt" and platform_key == "linux" and not os.access(binary_path, os.X_OK):
        raise Core31ProvisionError("BINARY_NOT_EXECUTABLE", f"binary is not executable: {spec['binary_relpath']}")

    archive_path = dest / spec["archive_name"]
    archive_verified = False
    if archive_path.is_file():
        arc_sha = sha256_file(archive_path)
        if arc_sha != spec["archive_sha256"]:
            raise Core31ProvisionError(
                "ARCHIVE_SHA256_MISMATCH",
                f"cached archive {spec['archive_name']} SHA-256 mismatch: got {arc_sha}, expected {spec['archive_sha256']}",
            )
        archive_verified = True

    must_check_bridge = (os.name != "nt" and platform_key == "linux") if require_posix_bridge is None else require_posix_bridge
    posix_bridge_verified = False
    if must_check_bridge:
        bridge_path = dest / spec["posix_bridge_relpath"]
        if not bridge_path.is_symlink():
            raise Core31ProvisionError(
                "POSIX_BRIDGE_MISSING",
                f"expected POSIX compat symlink {spec['posix_bridge_relpath']} -> {spec['posix_bridge_target']}",
            )
        if bridge_path.resolve() != binary_path.resolve():
            raise Core31ProvisionError(
                "POSIX_BRIDGE_TARGET_MISMATCH",
                f"{spec['posix_bridge_relpath']} does not resolve to verified {spec['binary_relpath']}",
            )
        if sha256_file(bridge_path) != spec["binary_sha256"]:
            raise Core31ProvisionError("POSIX_BRIDGE_SHA256_MISMATCH", "bridged binary digest mismatch")
        posix_bridge_verified = True

    return {
        "verified": True,
        "version": CORE_31_1_VERSION,
        "version_int": CORE_31_1_VERSION_INT,
        "platform": platform_key,
        "arch": spec["arch"],
        "archive_name": spec["archive_name"],
        "archive_sha256_expected": spec["archive_sha256"],
        "archive_cached_verified": archive_verified,
        "binary_relpath": spec["binary_relpath"],
        "binary_sha256": actual_sha,
        "posix_compat_bridge": posix_bridge_verified,
    }


def _download_verified_archive(url: str, target_path: Path, expected_sha256: str, timeout: int = 180) -> str:
    """Download a pinned HTTPS artifact atomically and verify its SHA-256 before moving into place."""
    if not url.startswith("https://"):
        raise Core31ProvisionError("INSECURE_URL", f"refusing non-HTTPS URL: {url!r}")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".core31-dl-", dir=str(target_path.parent))
    tmp_path = Path(tmp_name)
    os.close(fd)
    try:
        h = hashlib.sha256()
        req = urllib.request.Request(url, headers={"User-Agent": "shrincvm08-fetch-core31/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp, tmp_path.open("wb") as out:
            while chunk := resp.read(1 << 20):
                h.update(chunk)
                out.write(chunk)
        got = h.hexdigest()
        if got != expected_sha256:
            raise Core31ProvisionError(
                "ARCHIVE_SHA256_MISMATCH",
                f"downloaded archive SHA-256 mismatch: got {got}, expected {expected_sha256}",
            )
        os.replace(tmp_path, target_path)
        return got
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def provision_core31(destination: Path, platform_key: str) -> dict[str, Any]:
    """Ensure pinned Bitcoin Core 31.1.0 is downloaded, verified, safely extracted, and bridged."""
    if platform_key not in CORE_31_1_ARTIFACTS:
        raise Core31ProvisionError("UNSUPPORTED_PLATFORM", f"unknown platform key: {platform_key!r}")
    spec = CORE_31_1_ARTIFACTS[platform_key]
    dest = Path(destination).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    binary_path = dest / spec["binary_relpath"]

    if binary_path.is_file():
        actual_sha = sha256_file(binary_path)
        if actual_sha != spec["binary_sha256"]:
            raise Core31ProvisionError(
                "BINARY_SHA256_MISMATCH",
                f"existing {spec['binary_relpath']} failed pin check: got {actual_sha}, expected {spec['binary_sha256']}",
            )
        ensure_posix_compat_bridge(dest, platform_key)
        prov = verify_provisioned_core31(dest, platform_key)
        prov["mode"] = "cached"
        return prov

    archive_path = dest / spec["archive_name"]
    if archive_path.is_file():
        arc_sha = sha256_file(archive_path)
        if arc_sha != spec["archive_sha256"]:
            raise Core31ProvisionError(
                "ARCHIVE_SHA256_MISMATCH",
                f"existing cached archive {spec['archive_name']} failed pin check: got {arc_sha}, expected {spec['archive_sha256']}",
            )
    else:
        _download_verified_archive(spec["url"], archive_path, spec["archive_sha256"])

    if spec["archive_format"] == "tar.gz":
        safe_extract_tar_gz(archive_path, dest)
    elif spec["archive_format"] == "zip":
        safe_extract_zip(archive_path, dest)
    else:
        raise Core31ProvisionError("UNSUPPORTED_ARCHIVE_FORMAT", spec["archive_format"])

    ensure_posix_compat_bridge(dest, platform_key)
    prov = verify_provisioned_core31(dest, platform_key)
    prov["mode"] = "provisioned"
    return prov


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--destination",
        type=Path,
        default=DEFAULT_DESTINATION,
        help="Destination directory for pinned Core 31.1 artifacts (default: .deps/core31)",
    )
    parser.add_argument(
        "--platform",
        choices=("auto", "linux", "windows"),
        default="auto",
        help="Target artifact platform (default: auto)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify already-provisioned Core 31.1 binary offline without downloading (fails closed)",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        platform_key = detect_platform(args.platform)
        if args.check:
            provenance = verify_provisioned_core31(args.destination, platform_key)
            provenance["mode"] = "check"
        else:
            provenance = provision_core31(args.destination, platform_key)
    except Core31ProvisionError as exc:
        print(json.dumps({"verified": False, "error_code": exc.code, "error": exc.message}, sort_keys=True), file=sys.stderr)
        return 1
    except Exception as exc:
        print(json.dumps({"verified": False, "error_code": "UNEXPECTED_ERROR", "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1

    print(json.dumps(provenance, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
