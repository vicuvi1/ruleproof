"""Download, verify and iterate the public datasets. Nothing here is redistributed by this repo."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
from collections.abc import Iterator
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "data" / "sources.json").exists():
    ROOT = Path.cwd()
SOURCES = json.loads((ROOT / "data" / "sources.json").read_text())
HOLDOUT_PERCENT = 35


def cache_dir() -> Path:
    return Path(os.environ.get("RULEPROOF_CACHE", ROOT / ".cache"))


def manifest() -> dict[str, str]:
    """{recording path: sha256} for all attack recordings at the pinned commit."""
    lines = (ROOT / "data" / SOURCES["attack"]["manifest"]).read_text(encoding="utf-8").splitlines()
    return {line[66:]: line[:64] for line in lines if line}


def is_holdout(sha256: str) -> bool:
    """Decide by file hash, so nobody gets to choose which recordings are held out."""
    return int(sha256[:8], 16) % 100 < HOLDOUT_PERCENT


def sha256_file(path: Path) -> str:
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _download(url: str, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_suffix(target.suffix + ".part")
    with requests.get(url, stream=True, timeout=60) as response:
        response.raise_for_status()
        with open(partial, "wb") as handle:
            shutil.copyfileobj(response.raw, handle, 1 << 20)
    partial.replace(target)


def attack_dir() -> Path:
    return cache_dir() / "attack" / SOURCES["attack"]["commit"]


def fetch_attack() -> Path:
    """Download the pinned commit and check every recording against data/attack-recordings.sha256.

    The hash is checked per recording because GitHub does not promise that the bytes of a
    generated tarball stay the same.
    """
    target = attack_dir()
    expected = manifest()
    if not target.exists():
        source = SOURCES["attack"]
        repo = source["repo"].removeprefix("https://github.com/")
        archive = cache_dir() / "attack" / f"{source['commit']}.tar.gz"
        print(f"downloading {source['name']} @ {source['commit'][:12]}")
        _download(f"https://codeload.github.com/{repo}/tar.gz/{source['commit']}", archive)
        staging = Path(tempfile.mkdtemp(dir=archive.parent))
        with tarfile.open(archive) as tar:
            for member in tar:
                name = member.name.split("/", 1)[-1]
                if member.isfile() and name in expected:
                    out = staging / name
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(tar.extractfile(member).read())
        archive.unlink()
        staging.rename(target)
    bad = [n for n, digest in expected.items() if not (target / n).exists() or sha256_file(target / n) != digest]
    if bad:
        raise SystemExit(f"checksum mismatch or missing recording: {bad[:5]} (delete {target} and retry)")
    return target


def clean_archives(which: str) -> list[dict]:
    source = SOURCES["clean"]
    if which == "none":
        return []
    return [a for a in source["archives"] if which == "full" or a["name"] in source["subset"]]


def fetch_clean(archive: dict) -> Path:
    source = SOURCES["clean"]
    target = cache_dir() / "clean" / source["release"] / f"{archive['name']}.tgz"
    if not target.exists():
        print(f"downloading {archive['name']}.tgz ({archive['bytes'] / 1e6:.0f} MB)")
        _download(f"{source['repo']}/releases/download/{source['release']}/{archive['name']}.tgz", target)
    if sha256_file(target) != archive["sha256"]:
        raise SystemExit(f"checksum mismatch: {target} (delete it and retry)")
    return target


def stream_archive(path: Path, workdir: Path) -> Iterator[tuple[str, Path]]:
    """Unpack one EVTX at a time. The caller deletes each file when it is done with it."""
    with open(path, "rb") as raw, tarfile.open(fileobj=io.BufferedReader(raw, 1 << 20), mode="r|gz") as tar:
        for index, member in enumerate(tar):
            if member.isfile() and member.name.lower().endswith(".evtx"):
                out = workdir / f"{index}.evtx"
                with open(out, "wb") as handle:
                    shutil.copyfileobj(tar.extractfile(member), handle, 1 << 20)
                yield Path(member.name).name, out
