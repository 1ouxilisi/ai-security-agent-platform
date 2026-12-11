"""CLI: verify, render, and inspect episodes.

    python -m agentproof verify episode.json
    python -m agentproof render episode.json --out ./out
    python -m agentproof attribution episode.json

`verify` is the one that matters at submission time: it recomputes the hash
chain offline from the file alone, so a reviewer can confirm nothing was
edited after the fact without trusting this tool or its author.
"""

import argparse
import json
import sys
from pathlib import Path

from .recorder import Recorder
from .export import render_markdown, render_jsonl, render_attribution_json


def _cmd_verify(args) -> int:
    rec = Recorder.load(args.file)
    ok, bad = rec.verify_chain()
    if ok:
        print(f"OK  {len(rec.episode.steps)} steps, head={rec.episode.head_hash()[:16]}…")
        return 0
    print(f"BROKEN  at step {bad}; the record was altered after step {bad - 1}", file=sys.stderr)
    return 1


def _cmd_render(args) -> int:
    rec = Recorder.load(args.file)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = args.file.rsplit(".", 1)[0].split("/")[-1]

    (out / f"{stem}.md").write_text(render_markdown(rec.episode), encoding="utf-8")
    (out / f"{stem}.jsonl").write_text(render_jsonl(rec.episode), encoding="utf-8")
    (out / f"{stem}_attribution.json").write_text(
        json.dumps(render_attribution_json(rec.episode), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"wrote {stem}.md / .jsonl / _attribution.json to {out}")
    return 0


def _cmd_attribution(args) -> int:
    rec = Recorder.load(args.file)
    data = render_attribution_json(rec.episode)
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agentproof", description="Tamper-evident agent trajectory recorder")
    sub = ap.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("verify", help="recompute the hash chain")
    v.add_argument("file")
    v.set_defaults(func=_cmd_verify)

    r = sub.add_parser("render", help="produce markdown / jsonl / attribution")
    r.add_argument("file")
    r.add_argument("--out", default="./agentproof_out")
    r.set_defaults(func=_cmd_render)

    a = sub.add_parser("attribution", help="print attribution json only")
    a.add_argument("file")
    a.set_defaults(func=_cmd_attribution)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
