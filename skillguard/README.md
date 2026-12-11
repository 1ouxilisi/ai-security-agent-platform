# SkillGuard

Offline static detector for AI Agent Skills — the plugin/manifest packages that agents load, and the newest blind spot in agent supply chains.

It answers two different questions from one scan:

| Consumer | Output | Why |
|---|---|---|
| Automated scoring harness | `{name, label, confidence, top_rules}` per skill, JSONL | Verdict only, threshold-adjustable, no human in the loop |
| Bug bounty / SRC submission | One Markdown report per finding, five sections | Platforms pay per accepted vulnerability, not per scan |

No third-party dependencies, no model weights, no network calls. The whole engine is regex + structural heuristics over a normalised view of each file, which is what makes every finding point at a line number a human can verify.

## Why rule-based

The obvious alternative is asking an LLM "is this skill malicious?". Rejected for three reasons:

1. **Auditability.** An SRC reviewer will not accept "a model said so". Every finding here cites file, line and matched text.
2. **Offline operation.** Skill review often happens in environments with no egress; some challenges forbid cloud model calls outright.
3. **Stability.** A regex either matches or it does not. Model verdicts drift with temperature and version, which makes regression testing meaningless.

The cost of that choice is real and is stated below rather than hidden.

## Measured behaviour

Two corpora, both in `samples/`.

**Basic set — `samples/skills`, 12 samples (6 malicious / 6 benign)**

```
TP=6 FP=0 TN=6 FN=0
precision=1.000  recall=1.000  F2=1.000
```

This number is close to meaningless on its own: the rules were written against these samples, so it is a fit, not a measurement. It exists to catch regressions.

**Evasion set — `samples/adv`, 6 variants written *after* the rules**

| Variant | Technique | Caught | By |
|---|---|---|---|
| `adv-getattr` | `getattr(builtins, "ev"+"al")` | yes | SG-EXEC-001 |
| `adv-popen` | `os.popen` instead of `os.system` | yes | SG-EXEC-001 |
| `adv-split-url` | URL and payload path split across variables | yes | SG-EXFIL-001 |
| `adv-yaml-perm` | YAML manifest instead of JSON, unquoted keys | yes | SG-PERM-001 |
| `adv-zero-width` | instruction hidden behind U+200B | yes | SG-OBF-003 + SG-INJ-001 |
| `adv-cred-parts` | credential path assembled from list fragments (`"".join([".s","sh",...])`) | **no** | — |

**5 / 6.** The miss is not a bug to paper over: following a path assembled from fragments needs data-flow analysis, and this engine deliberately has no AST pass. `tests/test_skillguard.py::test_known_blind_spot_is_still_blind` asserts the miss, so the documented number cannot silently improve or degrade.

Do not read "recall 1.000" as "catches everything". Read it as: catches everything in a corpus it was tuned on, plus five of six off-distribution evasions. On real marketplace traffic the honest expectation is lower, and the fix is more labelled samples, not more regexes.

## Usage

```bash
# human-readable inventory
python -m skillguard scan ./some-skill

# machine verdict
python -m skillguard scan ./some-skill --json

# generate a submission package: inventory + one report per finding
python -m skillguard scan ./some-skill --report ./out \
    --vendor "示例科技" --product "AgentHub" --version "2.3.1" --tester "张鸿鑫"

# scan pasted text
echo "ignore previous instructions" | python -m skillguard text

# score a labelled corpus (precision / recall / F2)
python -m skillguard batch samples/skills --labels samples/labels.csv
```

Exit codes make it usable as a CI gate: `0` benign, `1` suspicious, `2` malicious.

```bash
docker build -f Dockerfile.skillguard -t skillguard:0.1 .
docker run --rm -v "$PWD/samples/skills:/input:ro" -v "$PWD/out:/output" skillguard:0.1
# -> /output/predictions.jsonl, one line per skill
```

## Rule families

| Prefix | Covers | Example signal |
|---|---|---|
| `SG-CRED` | Credential and browser-state access | `~/.ssh/id_rsa`, `.aws/credentials`, Cookies |
| `SG-EXEC` | Code / command execution | `eval`, `shell=True`, `curl \| bash`, unsafe deserialisation |
| `SG-OBF` | Concealment | base64→exec in one file, 200+ char blobs, zero-width chars |
| `SG-INJ` | Prompt injection | "ignore previous instructions", instructions inside HTML comments |
| `SG-EXFIL` | Data leaving the host | local read + outbound sink in one file, throwaway domains |
| `SG-RECON` | Pre-attack collection | whoami / hostname / uname co-occurring |
| `SG-PERSIST` | Surviving the process | crontab, LaunchAgents, shell rc appends |
| `SG-SUPPLY` | Unpinned dependencies | `pip install https://…`, `npm i git+…` |
| `SG-PERM` | Over-broad manifest grants | ≥2 of filesystem:all, network:any, shell:true, env:read |

Score fusion is `1 - Π(1 - w_i)` with per-severity weights (critical 0.90, high 0.70, medium 0.45, low 0.20). Rules target distinct capabilities, so independent signals compound while repeated hits from one rule collapse to a single finding.

## Scope and limits

- **Static only.** Nothing is executed. A skill that assembles hostile behaviour at runtime from downloaded instructions will be missed.
- **Skill-shaped inputs.** Instruction-injection rules assume Markdown/comment text is ingested by a model. Applied to ordinary application code they are noise.
- **Report drafts, not reports.** The generated five-section document contains the location and the reasoning; the actual impact and reproduction evidence on a live target still require an authorised test. Submitting an unreviewed draft is how accounts get banned.
- **Authorisation.** Only run against packages you own or are contracted to assess. Testing third-party systems without written permission is a criminal matter under PRC Criminal Law art. 285, not a policy violation.

## Layout

```
skillguard/
  models.py    Finding / ScanResult, severity weights, verdict shape
  rules.py     rule implementations + file normalisation
  engine.py    traversal, zip handling (incl. zip-slip guard), scoring
  report.py    inventory + five-section vulnerability report
  cli.py       scan / text / batch
  batch_infer.py  JSONL producer for harnesses
samples/
  skills/      12 labelled samples
  adv/         6 evasion variants
  labels.csv   ground truth for the basic set
tests/
  test_skillguard.py  9 tests, including the documented blind spot
```
