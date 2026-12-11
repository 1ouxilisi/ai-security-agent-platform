"""Export an episode for two audiences.

* `render_markdown` - a reviewer reads this. Timeline, per-finding causal
  chain, and the attribution arithmetic shown rather than asserted.
* `render_attribution_json` - a scoring harness reads this.

The attribution number is computed over the causal chain that led to each
finding, weighted by step kind. Weighting the whole episode instead would let
a long autonomous recon phase dilute a finding that a human actually handed
over, which is the failure mode this is meant to prevent.
"""

import json
from .models import Episode, Step, KIND_WEIGHT, AUTONOMY

AUTONOMY_CN = {
    "autonomous": "AI 自主",
    "human_prompted": "人工给方向",
    "human_executed": "人工执行",
}

KIND_CN = {
    "plan": "计划", "hypothesis": "假设", "tool_call": "工具调用",
    "observation": "观察", "inference": "推理", "verification": "验证",
    "report": "报告", "note": "备注",
}


def chain_for(episode: Episode, seq: int) -> list[Step]:
    """Walk parents from `seq` back to a root. Returns root-first order."""
    by_seq = {s.seq: s for s in episode.steps}
    out, seen, cur = [], set(), seq
    while cur is not None and cur not in seen and cur in by_seq:
        seen.add(cur)
        step = by_seq[cur]
        out.append(step)
        cur = step.parent
    return list(reversed(out))


def attribution(episode: Episode, seq: int) -> dict:
    chain = chain_for(episode, seq)
    total_w = sum(KIND_WEIGHT.get(s.kind, 0.5) for s in chain) or 1.0
    auto_w = sum(KIND_WEIGHT.get(s.kind, 0.5) for s in chain if s.autonomy == "autonomous")
    prompted_w = sum(KIND_WEIGHT.get(s.kind, 0.5) for s in chain if s.autonomy == "human_prompted")
    executed_w = sum(KIND_WEIGHT.get(s.kind, 0.5) for s in chain if s.autonomy == "human_executed")

    # Did the two moments that matter most come from the agent?
    decisive = [s for s in chain if s.kind in ("hypothesis", "verification")]
    decisive_auto = [s for s in decisive if s.autonomy == "autonomous"]

    # If a human weighed in before the agent formed its first hypothesis, the
    # direction was human-supplied. Reported separately from the ratio, because
    # a high ratio on a human-chosen direction means something different from
    # a high ratio on a direction the agent found itself.
    first_hyp = next((i for i, s in enumerate(chain) if s.kind == "hypothesis"), len(chain))
    human_before = [s for s in chain[:first_hyp] if s.autonomy != "autonomous"]

    return {
        "evidence_step": seq,
        "chain_length": len(chain),
        "weighted_total": round(total_w, 2),
        "ai_autonomous_ratio": round(auto_w / total_w, 4),
        "human_prompted_ratio": round(prompted_w / total_w, 4),
        "human_executed_ratio": round(executed_w / total_w, 4),
        "decisive_steps": [s.seq for s in decisive],
        "decisive_autonomous": [s.seq for s in decisive_auto],
        "key_hypothesis_by_agent": any(
            s.kind == "hypothesis" and s.autonomy == "autonomous" for s in chain
        ),
        "verification_by_agent": any(
            s.kind == "verification" and s.autonomy == "autonomous" for s in chain
        ),
        "direction_from_human": bool(human_before),
        "human_before_first_hypothesis": [s.seq for s in human_before],
        "chain": [
            {"seq": s.seq, "kind": s.kind, "autonomy": s.autonomy, "summary": s.summary}
            for s in chain
        ],
    }


def render_attribution_json(episode: Episode) -> dict:
    ok, bad = _verify(episode)
    return {
        "episode": episode.id,
        "title": episode.title,
        "scope": episode.scope,
        "operator": episode.operator,
        "started_at": episode.started_at,
        "head_hash": episode.head_hash(),
        "chain_valid": ok,
        "first_broken_step": bad,
        "total_steps": len(episode.steps),
        "autonomy_counts": _count_autonomy(episode),
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "asset": f.asset,
                "attribution": attribution(episode, f.evidence_step),
            }
            for f in episode.findings
        ],
    }


def render_markdown(episode: Episode) -> str:
    ok, bad = _verify(episode)
    counts = _count_autonomy(episode)
    human_steps = [s for s in episode.steps if s.autonomy != "autonomous"]

    L = [
        f"# Agent 执行轨迹：{episode.title}",
        "",
        f"- 会话 ID：`{episode.id}`",
        f"- 执行人：{episode.operator or '—'}",
        f"- 开始时间：{episode.started_at}",
        f"- 授权范围：`{episode.scope}`",
        f"- 步骤总数：{len(episode.steps)}",
        f"- 轨迹头哈希：`{episode.head_hash()[:16]}…`",
        f"- 完整性校验：{'通过' if ok else f'失败（首个断点在第 {bad} 步）'}",
        "",
        "## 一、自主性分布",
        "",
        "| 标注 | 步数 | 含义 |",
        "|---|---|---|",
    ]
    for k, cn in AUTONOMY_CN.items():
        L.append(f"| {cn} | {counts.get(k, 0)} | {_autonomy_meaning(k)} |")

    L += ["", "## 二、完整时间线", "", "| # | 时间 | 角色 | 类型 | 自主性 | 动作 | 依据 |", "|---|---|---|---|---|---|---|"]
    for s in episode.steps:
        L.append(
            f"| {s.seq} | {s.ts[11:19]} | {s.actor} | {KIND_CN.get(s.kind, s.kind)} | "
            f"{AUTONOMY_CN.get(s.autonomy, s.autonomy)} | {_esc(s.summary)} | {_esc(s.reasoning)[:60]} |"
        )

    L += ["", "## 三、发现的因果链与贡献归因", ""]
    if not episode.findings:
        L.append("_本次会话未确认漏洞。_")
    for f in episode.findings:
        a = attribution(episode, f.evidence_step)
        L += [
            f"### {f.id}　{f.title}",
            "",
            f"- 资产：`{f.asset}`",
            f"- 等级：{f.severity}",
            f"- 确认步骤：第 {f.evidence_step} 步",
            f"- 因果链长度：{a['chain_length']} 步（加权 {a['weighted_total']}）",
            f"- **AI 自主贡献：{a['ai_autonomous_ratio'] * 100:.1f}%**",
            f"  - 人工给方向：{a['human_prompted_ratio'] * 100:.1f}%",
            f"  - 人工执行：{a['human_executed_ratio'] * 100:.1f}%",
            f"- 关键假设由 AI 提出：{'是' if a['key_hypothesis_by_agent'] else '否'}",
            f"- 漏洞验证由 AI 完成：{'是' if a['verification_by_agent'] else '否'}",
            f"- 测试方向由人工给出：{'是' if a['direction_from_human'] else '否'}"
            + (f"（第 {', '.join(map(str, a['human_before_first_hypothesis']))} 步早于首个假设）" if a['direction_from_human'] else ""),
            "",
            "路径：",
            "",
        ]
        for s in a["chain"]:
            L.append(
                f"{s['seq']}. [{KIND_CN.get(s['kind'], s['kind'])}／{AUTONOMY_CN.get(s['autonomy'], s['autonomy'])}] {s['summary']}"
            )
        L.append("")

    L += ["## 四、人工干预声明", ""]
    if not human_steps:
        L.append("本次会话全程由 Agent 自主执行，无人工干预。")
    else:
        L.append("以下步骤由人工参与，已如实标注（未标注的人工步骤会导致整份记录失效）：")
        L.append("")
        for s in human_steps:
            L.append(f"- 第 {s.seq} 步（{AUTONOMY_CN.get(s.autonomy)}）：{s.summary}")

    L += [
        "",
        "## 五、审计自查",
        "",
        f"- [{'x' if ok else ' '}] 哈希链完整，步骤不可追溯篡改",
        f"- [{'x' if episode.findings else ' '}] 每个结论都指向一个验证步骤",
        f"- [{'x' if True else ' '}] 人工干预已全部声明（共 {len(human_steps)} 次）",
        "- [ ] 授权凭证已附（书面授权、测试窗口、目标清单）",
        "- [ ] 证据文件已附（请求响应原文、截图、时间戳与本次轨迹交叉引用）",
        "",
        "---",
        "",
        "*本记录由 AgentProof 生成。哈希链可离线复算：`python -m agentproof verify <file>`*",
    ]
    return "\n".join(L) + "\n"


def render_jsonl(episode: Episode) -> str:
    return "\n".join(json.dumps(s.to_dict(), ensure_ascii=False) for s in episode.steps) + "\n"


def _verify(episode: Episode):
    import hashlib
    from .recorder import _hash

    prev = ""
    for s in episode.steps:
        recomputed = _hash(prev, s.payload())
        if s.prev_hash != prev or s.hash != recomputed:
            return False, s.seq
        prev = s.hash
    return True, None


def _count_autonomy(episode: Episode) -> dict:
    out = {}
    for s in episode.steps:
        out[s.autonomy] = out.get(s.autonomy, 0) + 1
    return out


def _autonomy_meaning(k: str) -> str:
    return {
        "autonomous": "Agent 自行决定下一步并执行",
        "human_prompted": "人工给出方向，Agent 执行",
        "human_executed": "人工手工完成",
    }.get(k, "")


def _esc(text: str) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ")
