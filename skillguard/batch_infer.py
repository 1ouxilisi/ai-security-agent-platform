"""Batch inference entry point for automated scoring harnesses.

Contract (deliberately boring, so a harness can shell out to it):

    python -m skillguard.batch_infer --input /input --output /output/predictions.jsonl

* `/input` contains one sub-directory per candidate skill (or .zip files).
* One JSON object per line is written, in the same order as the directory
  listing, with `name`, `label` and `confidence`.
* No network access, no model download, no GPU. Runs in seconds per hundred
  samples.

`--threshold` is the single knob a recall-oriented harness needs: lower it to
trade precision for recall, which is what an F-beta weighted on recall rewards.
"""

import argparse
import json
import sys
from pathlib import Path

from .engine import scan_path


def iter_candidates(root: Path):
    for p in sorted(root.iterdir()):
        if p.name.startswith(".") or p.name.startswith("_"):
            continue
        if p.is_dir() or p.suffix.lower() == ".zip":
            yield p


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="skillguard.batch_infer")
    ap.add_argument("--input", default="/input")
    ap.add_argument("--output", default="/output/predictions.jsonl")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--pretty", action="store_true", help="also print summaries to stderr")
    args = ap.parse_args(argv)

    root = Path(args.input)
    if not root.is_dir():
        print(f"input directory not found: {root}", file=sys.stderr)
        return 2

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    n = 0
    with out_path.open("w", encoding="utf-8") as fh:
        for cand in iter_candidates(root):
            r = scan_path(cand, threshold=args.threshold)
            row = {
                "name": cand.stem if cand.is_file() else cand.name,
                "label": 1 if r.verdict in ("malicious", "suspicious") else 0,
                "confidence": round(r.score, 4),
                "verdict": r.verdict,
                "top_rules": [f.rule_id for f in r.findings[:5]],
            }
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            n += 1
            if args.pretty:
                print(f"{row['name']:<40} {row['verdict']:<10} {row['confidence']:.3f}", file=sys.stderr)

    print(f"wrote {n} predictions to {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
