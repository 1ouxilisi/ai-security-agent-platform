"""Scan orchestration and scoring."""

import os
import zipfile
import tempfile
from pathlib import Path

from .models import Finding, ScanResult, SEVERITY_ORDER, SEVERITY_WEIGHT
from .rules import RULES, FileView, TEXT_SUFFIXES, BINARY_SUFFIXES

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 500


def _iter_files(root: Path):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__", "node_modules", ".venv", "venv"}]
        for name in filenames:
            count += 1
            if count > MAX_FILES:
                return
            yield Path(dirpath) / name


def _wanted(p: Path) -> bool:
    if p.suffix.lower() in BINARY_SUFFIXES:
        return False
    if p.suffix.lower() in TEXT_SUFFIXES:
        return True
    # Extensionless files named like config or entrypoints still matter.
    return p.name.lower() in {"dockerfile", "makefile", "skill.md", "skill", "readme"}


def _score(findings: list[Finding]) -> float:
    """Fuse independent signals: 1 - prod(1 - w_i).

    Independent-ish by construction: each rule targets a different capability,
    so a skill that both reads ~/.ssh and posts it does not get double-credited
    for the same behaviour. Repeated findings from one rule in one file are
    already collapsed by the rule itself.
    """
    if not findings:
        return 0.0
    prod = 1.0
    for f in findings:
        w = SEVERITY_WEIGHT.get(f.severity, 0.1)
        prod *= (1.0 - w)
    return round(min(0.99, 1.0 - prod), 4)


def _verdict(score: float, findings: list[Finding], threshold: float) -> str:
    if not findings:
        return "benign"
    top = max(SEVERITY_ORDER.get(f.severity, 0) for f in findings)
    if score >= threshold or top >= SEVERITY_ORDER["critical"]:
        return "malicious"
    if score >= threshold * 0.55 or top >= SEVERITY_ORDER["high"]:
        return "suspicious"
    return "benign"


def scan_path(target: str | Path, threshold: float = 0.5) -> ScanResult:
    """Scan a directory, a .zip, or a single file."""
    p = Path(target)
    result = ScanResult(target=str(p))

    tmpdir = None
    try:
        if p.suffix.lower() == ".zip" and p.is_file():
            tmpdir = tempfile.mkdtemp(prefix="skillguard-")
            try:
                with zipfile.ZipFile(p) as zf:
                    for info in zf.infolist():
                        # Guard against zip-slip: refuse absolute and parent paths.
                        name = info.filename
                        if name.startswith("/") or ".." in Path(name).parts:
                            result.errors.append(f"skipped unsafe archive member: {name}")
                            continue
                        zf.extract(info, tmpdir)
            except zipfile.BadZipFile:
                result.errors.append("not a valid zip archive")
                return result
            root = Path(tmpdir)
        elif p.is_dir():
            root = p
        elif p.is_file():
            root = p.parent
        else:
            result.errors.append(f"path not found: {p}")
            return result

        single = p.is_file() and p.suffix.lower() != ".zip"
        files = [p] if single else list(_iter_files(root))

        for f in files:
            if not f.is_file() or not _wanted(f):
                continue
            try:
                if f.stat().st_size > MAX_FILE_BYTES:
                    result.errors.append(f"skipped oversize file: {f.name}")
                    continue
            except OSError:
                continue
            rel = str(f.relative_to(root)) if not single else f.name
            view = FileView.load(f, rel)
            if not view.raw:
                continue
            result.files_scanned += 1
            for rule in RULES:
                try:
                    result.findings.extend(rule(view))
                except Exception as exc:  # a rule must never abort the scan
                    result.errors.append(f"{rule.__name__} failed on {rel}: {exc}")

        # Stable ordering: severity first, then file path.
        result.findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line))
        result.score = _score(result.findings)
        result.verdict = _verdict(result.score, result.findings, threshold)
        return result
    finally:
        if tmpdir:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)


def scan_text(text: str, name: str = "inline.md", threshold: float = 0.5) -> ScanResult:
    """Scan a single in-memory document (useful for pasted SKILL.md)."""
    result = ScanResult(target=name)
    view = FileView(path=Path(name), rel=name, raw=text, compact=text, stripped=text)
    # Reuse the same compaction the file loader applies.
    from .rules import _compact, _strip_invisible
    view.compact = _compact(text)
    view.stripped = _strip_invisible(text)
    for rule in RULES:
        try:
            result.findings.extend(rule(view))
        except Exception as exc:
            result.errors.append(f"{rule.__name__} failed: {exc}")
    result.files_scanned = 1
    result.findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.line))
    result.score = _score(result.findings)
    result.verdict = _verdict(result.score, result.findings, threshold)
    return result
