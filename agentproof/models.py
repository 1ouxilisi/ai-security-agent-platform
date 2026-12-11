"""Trajectory data model.

A step is the atomic unit. It carries:
* what happened (`kind`, `summary`, `detail`)
* why (`reasoning`) - the part humans skip when they reconstruct a story later
* who drove it (`actor`, `autonomy`)
* how it connects (`parent`), so the chain from hypothesis to confirmed
  vulnerability can be walked without guessing
* an integrity commitment (`prev_hash`, `hash`)
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Optional

KINDS = {
    "plan",          # sets direction
    "hypothesis",    # a testable claim about a weakness
    "tool_call",     # an action against the target
    "observation",   # what came back
    "inference",     # what the observation means
    "verification",  # the weakness is confirmed, with evidence
    "report",        # written up
    "note",          # anything that does not fit above
}

AUTONOMY = {
    "autonomous",       # the agent chose this step itself
    "human_prompted",   # a human supplied the direction, agent executed
    "human_executed",   # a human did it by hand
}

# Weight of each kind when computing contribution. Hypothesis and verification
# are weighted highest because those are the two moments that turn "the agent
# clicked things" into "the agent found something".
KIND_WEIGHT = {
    "plan": 1.0,
    "hypothesis": 3.0,
    "tool_call": 2.0,
    "observation": 1.0,
    "inference": 2.0,
    "verification": 3.0,
    "report": 1.0,
    "note": 0.5,
}


@dataclass
class Step:
    seq: int
    ts: str
    actor: str
    kind: str
    summary: str
    detail: dict[str, Any] = field(default_factory=dict)
    reasoning: str = ""
    parent: Optional[int] = None
    autonomy: str = "autonomous"
    target: str = ""
    prev_hash: str = ""
    hash: str = ""

    def payload(self) -> dict[str, Any]:
        """Everything the hash covers - i.e. the step minus the hash itself."""
        d = asdict(self)
        d.pop("hash", None)
        return d

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A confirmed weakness, linked to the step that confirmed it."""
    id: str
    title: str
    severity: str
    evidence_step: int
    asset: str
    rule_id: str = ""
    note: str = ""


@dataclass
class Episode:
    id: str
    title: str
    scope: str          # authorised target range, verbatim
    operator: str
    started_at: str
    steps: list[Step] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def head_hash(self) -> str:
        return self.steps[-1].hash if self.steps else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "scope": self.scope,
            "operator": self.operator,
            "started_at": self.started_at,
            "head_hash": self.head_hash(),
            "steps": [s.to_dict() for s in self.steps],
            "findings": [asdict(f) for f in self.findings],
            "meta": self.meta,
        }
