"""AgentProof tests.

The point of this module is a claim that survives an auditor, so the tests
concentrate on the places where such a claim breaks: edited history, invented
parents, undeclared human steps, and a contribution number that can be gamed
by padding the log.

Run: python tests/test_agentproof.py
"""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentproof import Recorder, Finding  # noqa: E402
from agentproof.export import (  # noqa: E402
    attribution, chain_for, render_markdown, render_attribution_json,
)


def _mini() -> Recorder:
    rec = Recorder(title="t", scope="authorised: example.com", operator="tester")
    s1 = rec.plan("look around")
    s2 = rec.hypothesis("error page leaks the prompt", parent=s1.seq)
    s3 = rec.tool_call("send malformed request", parent=s2.seq)
    s4 = rec.observe("traceback contains system field", parent=s3.seq)
    rec.verify("prompt leak confirmed",
               finding=Finding(id="V1", title="prompt leak", severity="high",
                               evidence_step=0, asset="example.com/api"),
               parent=s4.seq)
    return rec


def test_chain_valid_on_fresh_episode():
    rec = _mini()
    ok, bad = rec.verify_chain()
    assert ok and bad is None


def test_edit_invalidates_chain_and_locates_step():
    rec = _mini()
    rec.episode.steps[2].summary = "something the agent never did"
    ok, bad = rec.verify_chain()
    assert not ok
    assert bad == 3, f"expected break at step 3, got {bad}"


def test_edit_after_target_keeps_prefix_valid():
    """Tampering at step 4 must not invalidate steps 1-3."""
    rec = _mini()
    rec.episode.steps[3].detail = {"tampered": True}
    ok, bad = rec.verify_chain()
    assert not ok and bad == 4


def test_reforging_hash_still_fails_downstream():
    """A forger who recomputes the edited step's hash breaks the next one."""
    from agentproof.recorder import _hash
    rec = _mini()
    victim = rec.episode.steps[2]
    victim.summary = "rewritten"
    victim.hash = _hash(victim.prev_hash, victim.payload())
    ok, bad = rec.verify_chain()
    assert not ok, "recomputed hash must still break the following step"
    assert bad == 4


def test_persist_and_reload_roundtrip():
    rec = _mini()
    with tempfile.TemporaryDirectory() as d:
        p = rec.save(Path(d) / "ep.json")
        again = Recorder.load(p)
        assert again.verify_chain()[0]
        assert len(again.episode.steps) == len(rec.episode.steps)
        assert again.episode.head_hash() == rec.episode.head_hash()


def test_invalid_parent_rejected():
    rec = Recorder(title="t", scope="s")
    try:
        rec.add("plan", "x", parent=5)
    except ValueError:
        return
    raise AssertionError("nonexistent parent accepted")


def test_bad_kind_and_autonomy_rejected():
    rec = Recorder(title="t", scope="s")
    for kwargs in ({"kind": "hack", "summary": "x"},
                   {"kind": "plan", "summary": "x", "autonomy": "robot"}):
        try:
            rec.add(**kwargs)
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid step: {kwargs}")


def test_chain_walks_parents_only():
    rec = Recorder(title="t", scope="s")
    a = rec.plan("root")
    b = rec.add("note", "unrelated branch")
    c = rec.hypothesis("follows a", parent=a.seq)
    chain = chain_for(rec.episode, c.seq)
    assert [s.seq for s in chain] == [a.seq, c.seq], [s.seq for s in chain]
    assert b.seq not in [s.seq for s in chain]


def test_human_step_lowers_attribution():
    rec = _mini()
    base = attribution(rec.episode, 5)["ai_autonomous_ratio"]

    rec2 = Recorder(title="t2", scope="s")
    h = rec2.human("analyst pointed at the error page", how="human_prompted")
    x = rec2.hypothesis("error page leaks prompt", parent=h.seq)
    y = rec2.tool_call("send malformed request", parent=x.seq)
    z = rec2.observe("leak", parent=y.seq)
    rec2.verify("confirmed", finding=Finding(id="V", title="t", severity="high",
                                             evidence_step=0, asset="a"), parent=z.seq)
    lowered = attribution(rec2.episode, 5)["ai_autonomous_ratio"]
    assert lowered < base, f"human intervention did not lower ratio: {lowered} >= {base}"
    assert attribution(rec2.episode, 5)["direction_from_human"] is True


def test_padding_log_does_not_inflate_attribution():
    """Adding autonomous steps on another branch must not raise the ratio."""
    rec = _mini()
    before = attribution(rec.episode, 5)["ai_autonomous_ratio"]
    for i in range(20):
        rec.plan(f"unrelated detour {i}")
    after = attribution(rec.episode, 5)["ai_autonomous_ratio"]
    assert after == before, f"padding changed attribution: {before} -> {after}"


def test_markdown_contains_required_sections():
    rec = _mini()
    md = render_markdown(rec.episode)
    for part in ["自主性分布", "完整时间线", "因果链与贡献归因", "人工干预声明", "审计自查"]:
        assert part in md, f"missing: {part}"
    assert "完整性校验：通过" in md


def test_attribution_json_is_machine_readable():
    rec = _mini()
    data = render_attribution_json(rec.episode)
    assert data["chain_valid"] is True
    assert data["total_steps"] == len(rec.episode.steps)
    f = data["findings"][0]
    assert 0.0 <= f["attribution"]["ai_autonomous_ratio"] <= 1.0
    assert isinstance(f["attribution"]["chain"], list)


def test_negative_result_is_preserved():
    """Failed hypotheses must survive into the export."""
    rec = _mini()
    rec.infer("that path was rejected by tenant isolation")
    md = render_markdown(rec.episode)
    assert "tenant isolation" in md


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except AssertionError as e:
                fails += 1
                print(f"FAIL {name}: {e}")
    print(f"\n{'All tests passed.' if not fails else f'{fails} failed'}")
    sys.exit(1 if fails else 0)
