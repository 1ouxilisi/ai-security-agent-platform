"""Dataclasses shared by the engine, the CLI and the report writer."""

from dataclasses import dataclass, field, asdict
from typing import Any


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Weight used to fold a finding into the aggregate confidence score.
SEVERITY_WEIGHT = {"critical": 0.90, "high": 0.70, "medium": 0.45, "low": 0.20, "info": 0.05}


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    title: str
    description: str
    file: str
    line: int
    evidence: str
    remediation: str
    # How easy it is for the skill to hide this behaviour from a reviewer.
    stealth: int = 0  # 0 = blatant, 3 = obfuscated / split across lines

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["evidence"] = self.evidence[:400]
        return d


@dataclass
class ScanResult:
    target: str
    verdict: str = "benign"  # malicious | suspicious | benign
    score: float = 0.0
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        if not self.findings:
            return "info"
        return max(self.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0)).severity

    def counts(self) -> dict[str, int]:
        out = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def to_verdict_json(self) -> dict[str, Any]:
        """Shape consumed by automated scoring harnesses.

        `label` and `confidence` are deliberately separate: a harness that
        weights recall can lower its own cut-off without re-running the engine.
        """
        return {
            "engine": "skillguard",
            "version": __import__("skillguard").__version__,
            "target": self.target,
            "label": 1 if self.verdict in ("malicious", "suspicious") else 0,
            "verdict": self.verdict,
            "confidence": round(self.score, 4),
            "max_severity": self.max_severity,
            "files_scanned": self.files_scanned,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }
