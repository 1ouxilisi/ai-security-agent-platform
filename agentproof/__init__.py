"""AgentProof - auditable evidence that an agent, not a human, found the bug.

Built for scoring regimes that award a "AI contribution" bonus and require the
claim to be provable from a process record rather than asserted. Three pieces:

1. A hash-chained step log. Each step commits to its predecessor, so a
   timeline cannot be edited after the fact without breaking verification.
2. An autonomy label on every step. Human help is recorded, not hidden -
   an audit that catches an undeclared human step invalidates the whole claim,
   while a declared one only costs some attribution weight.
3. A weighted attribution report over the causal chain that actually led to
   each finding, not over the total step count.

Design stance: this records what happened, including the parts that make the
agent look less impressive. That is the only version of the record that
survives scrutiny.
"""

__version__ = "0.1.0"

from .models import Step, Episode, Finding  # noqa: F401
from .recorder import Recorder  # noqa: F401
