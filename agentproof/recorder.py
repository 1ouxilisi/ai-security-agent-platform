"""Append-only recorder with a hash chain.

    rec = Recorder(title="...", scope="authorised: *.example.com", operator="...")
    s1 = rec.plan("Enumerate the chat endpoint", reasoning="...")
    s2 = rec.hypothesis("System prompt is echoed on error", parent=s1)
    s3 = rec.tool_call("POST /v1/chat", detail={"payload": "..."}, parent=s2)
    ...
    rec.verify("Prompt injection confirmed", finding=Finding(...), parent=s5)

Every append recomputes the chain. There is no update or delete method on
purpose: an append-only log is the only kind that supports a claim of
tamper-evidence.
"""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .models import Step, Episode, Finding, KINDS, AUTONOMY


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _canonical(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(prev_hash: str, payload: dict[str, Any]) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode("utf-8"))
    h.update(b"\x00")
    h.update(_canonical(payload).encode("utf-8"))
    return h.hexdigest()


class Recorder:
    def __init__(self, title: str, scope: str, operator: str = "", episode_id: Optional[str] = None):
        self.episode = Episode(
            id=episode_id or uuid.uuid4().hex[:12],
            title=title,
            scope=scope,
            operator=operator,
            started_at=_now(),
        )
        self._seq = 0

    # -- core append -------------------------------------------------------
    def add(self, kind: str, summary: str, *, detail: Optional[dict] = None,
            reasoning: str = "", parent: Optional[int] = None,
            autonomy: str = "autonomous", actor: Optional[str] = None,
            target: str = "") -> Step:
        if kind not in KINDS:
            raise ValueError(f"unknown step kind: {kind}")
        if autonomy not in AUTONOMY:
            raise ValueError(f"unknown autonomy label: {autonomy}")
        if parent is not None and not (1 <= parent <= self._seq):
            raise ValueError(f"parent step {parent} does not exist")

        self._seq += 1
        prev = self.episode.head_hash()
        step = Step(
            seq=self._seq,
            ts=_now(),
            actor=actor or ("human" if autonomy == "human_executed" else "agent"),
            kind=kind,
            summary=summary,
            detail=detail or {},
            reasoning=reasoning,
            parent=parent,
            autonomy=autonomy,
            target=target,
            prev_hash=prev,
        )
        step.hash = _hash(prev, step.payload())
        self.episode.steps.append(step)
        return step

    # -- convenience wrappers ---------------------------------------------
    def plan(self, summary: str, **kw) -> Step:
        return self.add("plan", summary, **kw)

    def hypothesis(self, summary: str, **kw) -> Step:
        return self.add("hypothesis", summary, **kw)

    def tool_call(self, summary: str, **kw) -> Step:
        return self.add("tool_call", summary, **kw)

    def observe(self, summary: str, **kw) -> Step:
        return self.add("observation", summary, **kw)

    def infer(self, summary: str, **kw) -> Step:
        return self.add("inference", summary, **kw)

    def verify(self, summary: str, finding: Optional[Finding] = None, **kw) -> Step:
        step = self.add("verification", summary, **kw)
        if finding:
            if finding.evidence_step and finding.evidence_step != step.seq:
                raise ValueError("finding.evidence_step must match the verifying step")
            finding.evidence_step = step.seq
            self.episode.findings.append(finding)
        return step

    def report(self, summary: str, **kw) -> Step:
        return self.add("report", summary, **kw)

    # -- human steps, recorded loudly -------------------------------------
    def human(self, summary: str, how: str = "human_executed", **kw) -> Step:
        """Record a human action.

        `how="human_prompted"` means the human supplied direction and the agent
        executed; `how="human_executed"` means the human did it by hand. Both
        are declared, because an undeclared one is what kills the claim.
        """
        return self.add("note", summary, autonomy=how, actor="human", **kw)

    # -- integrity ---------------------------------------------------------
    def verify_chain(self) -> tuple[bool, Optional[int]]:
        """Recompute the chain. Returns (ok, first_bad_seq)."""
        prev = ""
        for step in self.episode.steps:
            recomputed = _hash(prev, step.payload())
            if step.prev_hash != prev or step.hash != recomputed:
                return False, step.seq
            prev = step.hash
        return True, None

    # -- persistence -------------------------------------------------------
    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            json.dumps(self.episode.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return p

    @classmethod
    def load(cls, path: str | Path) -> "Recorder":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        rec = cls(
            title=data["title"],
            scope=data["scope"],
            operator=data.get("operator", ""),
            episode_id=data["id"],
        )
        rec.episode.started_at = data["started_at"]
        rec.episode.meta = data.get("meta", {})
        for raw in data["steps"]:
            step = Step(**raw)
            rec.episode.steps.append(step)
            rec._seq = max(rec._seq, step.seq)
        for f in data.get("findings", []):
            rec.episode.findings.append(Finding(**f))
        return rec
