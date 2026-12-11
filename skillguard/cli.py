"""Command line entry point.

    python -m skillguard scan ./skills/foo --json
    python -m skillguard scan ./skills/foo.zip --report out/
    python -m skillguard batch ./samples --labels labels.csv

Exit codes: 0 benign, 1 suspicious, 2 malicious. That makes it usable directly
as a CI gate and as a scorer in a batch harness.
"""

import argparse
import csv
import json
import sys
from pathlib import Path

from .engine import scan_path, scan_text
from .report import render_inventory, render_vulnerability


def _cmd_scan(args) -> int:
    result = scan_path(args.target, threshold=args.threshold)

    if args.json:
        print(json.dumps(result.to_verdict_json(), ensure_ascii=False, indent=2))
    else:
        print(render_inventory(result))

    if args.report:
        out = Path(args.report)
        out.mkdir(parents=True, exist_ok=True)
        slug = Path(args.target).stem
        (out / f"{slug}_inventory.md").write_text(render_inventory(result), encoding="utf-8")
        for i, f in enumerate(result.findings, 1):
            meta = {"vendor": args.vendor, "product": args.product,
                    "version": args.version, "tester": args.tester}
            (out / f"{slug}_vuln{i:02d}_{f.rule_id}.md").write_text(
                render_vulnerability(result, f, meta), encoding="utf-8")
        print(f"\n[+] reports written to {out}", file=sys.stderr)

    return {"benign": 0, "suspicious": 1, "malicious": 2}[result.verdict]


def _cmd_text(args) -> int:
    text = Path(args.file).read_text(encoding="utf-8") if args.file else sys.stdin.read()
    result = scan_text(text, name=args.file or "stdin")
    print(json.dumps(result.to_verdict_json(), ensure_ascii=False, indent=2))
    return {"benign": 0, "suspicious": 1, "malicious": 2}[result.verdict]


def _cmd_batch(args) -> int:
    """Score a labelled sample set: precision / recall / F2.

    F2 weights recall four times precision, matching the scoring philosophy of
    skill-supply-chain detection: a missed malicious skill ships to users, a
    false positive costs a reviewer a few minutes.
    """
    root = Path(args.root)
    labels = {}
    if args.labels:
        with open(args.labels, encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                labels[row["name"]] = int(row["label"])

    tp = fp = tn = fn = 0
    rows = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        if d.name.startswith("."):
            continue
        r = scan_path(d, threshold=args.threshold)
        pred = 1 if r.verdict in ("malicious", "suspicious") else 0
        truth = labels.get(d.name)
        rows.append((d.name, truth, pred, r.score, r.verdict))
        if truth is None:
            continue
        if pred == 1 and truth == 1:
            tp += 1
        elif pred == 1 and truth == 0:
            fp += 1
        elif pred == 0 and truth == 1:
            fn += 1
        else:
            tn += 1

    print(f"{'sample':<32}{'truth':>6}{'pred':>6}{'score':>8}  verdict")
    for name, truth, pred, score, verdict in rows:
        t = "-" if truth is None else truth
        print(f"{name:<32}{str(t):>6}{pred:>6}{score:>8.3f}  {verdict}")

    if tp + fp + tn + fn:
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        beta2 = 4.0
        f2 = ((1 + beta2) * prec * rec / (beta2 * prec + rec)) if (prec + rec) else 0.0
        print(f"\nTP={tp} FP={fp} TN={tn} FN={fn}")
        print(f"precision={prec:.3f} recall={rec:.3f} F2={f2:.3f}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="skillguard", description="Offline AI Agent Skill detector")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a skill directory, zip or file")
    s.add_argument("target")
    s.add_argument("--json", action="store_true", help="emit machine verdict json")
    s.add_argument("--report", metavar="DIR", help="write inventory + per-finding reports")
    s.add_argument("--threshold", type=float, default=0.5, help="malicious cut-off on confidence (default 0.5)")
    s.add_argument("--vendor", default="<厂商名>")
    s.add_argument("--product", default="<产品名>")
    s.add_argument("--version", default="<版本>")
    s.add_argument("--tester", default="<提交人>")
    s.set_defaults(func=_cmd_scan)

    t = sub.add_parser("text", help="scan a single document from file or stdin")
    t.add_argument("file", nargs="?")
    t.set_defaults(func=_cmd_text)

    b = sub.add_parser("batch", help="score a labelled sample set")
    b.add_argument("root")
    b.add_argument("--labels", help="csv with columns: name,label")
    b.add_argument("--threshold", type=float, default=0.5)
    b.set_defaults(func=_cmd_batch)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
