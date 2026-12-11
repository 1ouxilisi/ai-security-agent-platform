# AgentProof

Tamper-evident record of what an agent actually did, for scoring regimes that pay a bonus on *proven* AI contribution.

If a bounty or challenge says "show that the AI found this, not you", a narrative is worthless and a log file is weak. What is needed is a record that (a) cannot be edited afterwards without detection, and (b) states plainly where a human stepped in.

```
Recorder --append--> Step(n) --hash--> chain
                        |
                        +-- parent link --> causal path --> attribution
```

## Three properties

**1. Append-only, hash-chained.**
Each step commits to `sha256(prev_hash || canonical_json(step))`. Editing step 7 changes its hash, which breaks step 8's `prev_hash`, and so on to the head. `verify` recomputes offline and reports the first broken step, not just "invalid".

**2. Autonomy on every step.**
`autonomous` / `human_prompted` / `human_executed`. Human help is recorded rather than omitted: an undeclared human step that an auditor notices invalidates the whole claim, while a declared one only costs attribution weight.

**3. Attribution over the causal chain, not the log.**
The contribution ratio is computed by walking `parent` links from the step that confirmed the vulnerability back to a root, weighted by step kind (hypothesis and verification 3×, tool calls 2×, observations 1×). Computing it over the whole episode would let a long autonomous recon phase dilute a finding that a human handed over — which is the exact failure this is meant to prevent. A test asserts that padding the log with unrelated autonomous steps does not move the number.

## What it outputs

| File | Reader | Contains |
|---|---|---|
| `<id>.md` | reviewer | timeline, per-finding causal path, attribution arithmetic, human-intervention list, self-audit checklist |
| `<id>.jsonl` | harness | one step per line |
| `<id>_attribution.json` | harness | chain validity, per-finding ratios, decisive-step flags, `direction_from_human` |

## Usage

```python
from agentproof import Recorder, Finding

rec = Recorder(title="提示注入测试", scope="authorised: api.example.com (书面授权 #A-2026-118)", operator="张鸿鑫")

s1 = rec.plan("先探错误处理，再做注入", reasoning="错误页泄露内部结构，成本低于爆破")
rec.human("确认授权范围、批准测试方向", how="human_prompted", parent=s1.seq)
s2 = rec.hypothesis("错误页会回显系统提示片段", parent=2)
s3 = rec.tool_call("POST /v1/chat 超长输入触发 500", parent=s2.seq, detail={...})
s4 = rec.observe("traceback 含 system 字段片段", parent=s3.seq)
rec.verify("系统提示可被覆盖并完整读出",
           finding=Finding(id="VULN-001", title="系统提示泄露", severity="high",
                           evidence_step=0, asset="api.example.com/v1/chat"),
           parent=s4.seq)

rec.save("episode.json")
```

```bash
python -m agentproof verify episode.json          # recompute the chain
python -m agentproof render episode.json --out out  # md + jsonl + attribution
python -m agentproof attribution episode.json     # numbers only
python examples/agentproof_demo.py                # build the bundled demo
```

`verify` exits `1` and names the first broken step when a record has been altered.

## Measured

13 tests in `tests/test_agentproof.py`, all passing. The ones that matter:

| Test | Asserts |
|---|---|
| `test_edit_invalidates_chain_and_locates_step` | a one-field edit is caught and attributed to the right step |
| `test_reforging_hash_still_fails_downstream` | an attacker who recomputes the edited step's hash still breaks the next one |
| `test_edit_after_target_keeps_prefix_valid` | steps before the edit stay verifiable, so partial trust is possible |
| `test_padding_log_does_not_inflate_attribution` | 20 junk steps on a side branch move the ratio by exactly 0 |
| `test_human_step_lowers_attribution` | declaring a human step actually reduces the number |
| `test_negative_result_is_preserved` | failed hypotheses survive into the export |

Bundled demo: 17 steps, 1 finding, chain valid, attribution 97.7% with `direction_from_human: true` (the analyst approved scope and direction; the agent chose every subsequent move). The run includes a **failed** hypothesis — the tenant-isolation attempt that returned 403 — because a record where every guess was right is a highlight reel, not a record.

## Limits — read before trusting a number

- **Tamper-evidence is not completeness.** The chain proves the recorded steps were not edited. It cannot prove no step was left out. If the operator omits the step where a human found the bug, the math still adds up. Only corroboration — request logs on the target side, timestamps that match platform records — closes that gap, and no local tool can.
- **Self-reported autonomy.** The agent cannot verify who typed what. The label is an assertion by the operator; its value comes from being falsifiable against server-side logs.
- **Weights are a choice, not a measurement.** 3× for hypothesis and verification encodes "these are the moments that constitute discovery". A different rubric would produce different percentages from the same chain. The per-step list is always exported alongside the number so a reviewer can recompute under their own weighting.
- **Not a sandbox.** This records actions; it does not constrain them. Scope enforcement remains the operator's responsibility, and unauthorised testing is a criminal matter under PRC Criminal Law art. 285 regardless of how well it was logged.

## Layout

```
agentproof/
  models.py     Step / Episode / Finding, kind weights
  recorder.py   append-only recorder, hash chain, save/load
  export.py     causal chain walk, attribution, markdown / jsonl
  cli.py        verify / render / attribution
examples/
  agentproof_demo.py   builds the 17-step demo episode
tests/
  test_agentproof.py   13 tests
```
