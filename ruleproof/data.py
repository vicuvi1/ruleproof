"""Download the pinned public datasets and find recordings inside them."""

from __future__ import annotations

import hashlib
import os
import subprocess
import tarfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CACHE = Path(os.environ.get("RULEPROOF_CACHE", ROOT / ".cache"))


def sources() -> dict:
    return yaml.safe_load((ROOT / "data" / "sources.yml").read_text())


def baselines(split: str | None = None) -> list[str]:
    clean = sources()["clean"]
    return [n for s in ("tuning", "unseen") if split in (None, s) for n in clean[s]]


def split_of(baseline: str) -> str:
    return "tuning" if baseline in sources()["clean"]["tuning"] else "unseen"


def _git(*args: str, cwd: Path) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def fetch_git(name: str) -> Path:
    src, dest = sources()[name], CACHE / name
    if (dest / ".git").exists() and _git("rev-parse", "HEAD", cwd=dest) == src["commit"]:
        return dest
    dest.mkdir(parents=True, exist_ok=True)
    _git("init", "-q", cwd=dest)
    _git("config", "remote.origin.url", src["url"], cwd=dest)
    if "sparse" in src:
        _git("config", "remote.origin.promisor", "true", cwd=dest)
        _git("config", "remote.origin.partialclonefilter", "blob:none", cwd=dest)
        _git("sparse-checkout", "set", *src["sparse"], cwd=dest)
        _git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", src["commit"], cwd=dest)
    else:
        _git("fetch", "-q", "--depth", "1", "origin", src["commit"], cwd=dest)
    _git("checkout", "-q", "--force", src["commit"], cwd=dest)
    return dest


def fetch_baseline(name: str) -> Path:
    clean = sources()["clean"]
    want = clean[split_of(name)][name]
    dest = CACHE / "clean" / name
    if (dest / ".verified").exists():
        return dest
    dest.mkdir(parents=True, exist_ok=True)
    archive = dest.with_suffix(".tgz")
    urllib.request.urlretrieve(clean["url"].format(name=name), archive)
    with archive.open("rb") as fh:
        got = hashlib.file_digest(fh, "sha256").hexdigest()
    if got != want:
        archive.unlink()
        raise SystemExit(f"{name}: SHA-256 is {got}, expected {want}. Refusing to use it.")
    with tarfile.open(archive) as tar:
        tar.extractall(dest, filter="data")
    archive.unlink()
    (dest / ".verified").write_text(want)
    return dest


def fetch(clean: list[str], holdout: bool = True) -> None:
    jobs = [lambda: fetch_git("development")]
    if holdout:
        jobs.append(lambda: fetch_git("holdout"))
    jobs += [lambda n=n: fetch_baseline(n) for n in clean]
    with ThreadPoolExecutor(4) as pool:
        for path in pool.map(lambda job: job(), jobs):
            print(f"  ready  {path.relative_to(CACHE)}")


def recording(path: str) -> Path:
    return CACHE / "development" / path


def recordings() -> list[str]:
    root = CACHE / "development"
    return sorted(str(p.relative_to(root)) for p in root.rglob("*.evtx"))


HOLDOUT = CACHE / "holdout" / "datasets" / "atomic"


def holdout_recording(path: str) -> Path:
    return HOLDOUT / "windows" / path


def holdout_recordings() -> list[str]:
    root = HOLDOUT / "windows"
    return sorted(str(p.relative_to(root)) for p in root.rglob("*.zip") if "network" not in p.parts)


def holdout_labels() -> dict[str, dict]:
    """ATT&CK labels written by the dataset's own authors: {recording: {title, techniques}}."""
    labels: dict[str, dict] = {}
    known = set(holdout_recordings())
    for path in sorted((HOLDOUT / "_metadata").glob("*.yaml")):
        meta = yaml.safe_load(path.read_text())
        techniques = {
            a["technique"] + (f".{a['sub-technique']}" if a.get("sub-technique") else "")
            for a in meta.get("attack_mappings") or []
        }
        for item in meta.get("files") or []:
            name = item["link"].split("/datasets/atomic/windows/")[-1]
            if name in known:
                entry = labels.setdefault(name, {"title": meta["title"], "techniques": set()})
                entry["techniques"] |= techniques
    return labels


def baseline_files(name: str) -> list[Path]:
    return sorted((CACHE / "clean" / name).rglob("*.evtx"))
