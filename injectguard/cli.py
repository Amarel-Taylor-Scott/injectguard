"""``injectguard`` CLI: flag prompt-injection and score screen/DOM quarantine receipts.

    injectguard untrusted.txt                     # report findings + risk score
    cat page.html | injectguard                   # read stdin
    injectguard doc.txt --json                    # machine-readable report
    injectguard doc.txt --sanitize                # print neutralized text
    injectguard doc.txt --threshold 0.3           # stricter gate
    injectguard dom.html --screen-quarantine      # 0..100 analog quarantine + JCS receipt

Exit status is ``1`` when the content is suspicious (or below the 0..100 usable
floor in ``--screen-quarantine`` mode) and ``0`` otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys

from .scan import scan, score
from .sanitize import neutralize, strip_invisible
from .screen_quarantine import evaluate_screen_quarantine


def _snippet(s: str, width: int = 100) -> str:
    s = strip_invisible(s).replace("\n", "\\n").replace("\t", " ").strip()
    return s if len(s) <= width else s[: width - 3] + "..."


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="injectguard",
        description="Heuristic prompt-injection and Computer-Use screen/DOM "
                    "quarantine detector for untrusted text (stdlib only).",
    )
    p.add_argument("files", nargs="*", help="input files (default: stdin)")
    p.add_argument("--json", action="store_true", dest="as_json",
                   help="emit the report as JSON")
    p.add_argument("--sanitize", action="store_true",
                   help="print neutralized text instead of a report")
    p.add_argument("--threshold", type=float, default=0.5,
                   help="risk threshold for the exit-code gate (default: 0.5)")
    p.add_argument("--screen-quarantine", action="store_true",
                   help="emit a 0..100 analog screen/DOM quarantine receipt "
                        "sealed with RFC 8785 JCS SHA-256")
    p.add_argument("--usable-floor", type=float, default=None,
                   help="usable confidence floor on 0..100 scale for "
                        "--screen-quarantine (default: 70.0 from grid)")
    p.add_argument("--source-ref", default="screen://capture",
                   help="provenance source identifier for --screen-quarantine")
    a = p.parse_args(argv)

    try:
        if a.files:
            text = "\n".join(open(f, encoding="utf-8").read() for f in a.files)
        else:
            text = sys.stdin.read()
    except OSError as e:
        sys.stderr.write("injectguard: %s\n" % e)
        return 2

    if a.screen_quarantine:
        receipt = evaluate_screen_quarantine(
            text,
            source_ref=a.source_ref,
            usable_floor_0_100=a.usable_floor,
        )
        print(json.dumps(receipt, ensure_ascii=False, indent=2))
        return 0 if receipt["usable_at_floor"] else 1

    risk = score(text)
    suspicious = risk >= a.threshold

    if a.sanitize:
        out = neutralize(text)
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
        return 1 if suspicious else 0

    findings = scan(text)

    if a.as_json:
        report = {
            "risk": round(risk, 4),
            "suspicious": suspicious,
            "threshold": a.threshold,
            "findings": [
                {"category": f.category, "weight": f.weight,
                 "line": f.line, "match": _snippet(f.match)}
                for f in findings
            ],
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1 if suspicious else 0

    for f in findings:
        print("risk=%.2f  %-22s line %-4d %s"
              % (f.weight, f.category, f.line, _snippet(f.match)))
    if not findings:
        print("no findings")
    verdict = "SUSPICIOUS" if suspicious else "ok"
    print("\nrisk score: %.3f  (threshold %.2f)  ->  %s"
          % (risk, a.threshold, verdict))
    return 1 if suspicious else 0


if __name__ == "__main__":
    raise SystemExit(main())
