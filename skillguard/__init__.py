"""SkillGuard - offline detection engine for AI Agent Skills.

Two output targets, one detection core:

1. Machine verdict  -> JSON with label + confidence, for automated scoring
   (e.g. Skill supply-chain challenge blue team, F2-scored).
2. Human report     -> four-section vulnerability report, for SRC submission
   (title / impact / reproduction / evidence / remediation).

Zero third-party dependencies on purpose: the engine must run air-gapped,
with no outbound LLM call.
"""

__version__ = "0.1.0"

from .models import Finding, ScanResult  # noqa: F401
from .engine import scan_path, scan_text  # noqa: F401
