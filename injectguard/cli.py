"""``injectguard`` CLI — flag prompt-injection in untrusted text from the shell.

    injectguard untrusted.txt                 # report findings + risk score
    cat page.html | injectguard               # read stdin
    injectguard doc.txt --json                # machine-readable report
    injectguard doc.txt --sanitize            # print neutralized text
    injectguard doc.txt --threshold 0.3       # stricter gate

Exit status is ``1`` when the content is suspicious (risk >= threshold) and
``0`` otherwise, so it works as a gate:  ``injectguard doc.txt && feed-to-llm``.
"""

from __future__ import annotations

import argparse
import json
import sys

from .scan import scan, score
from .sanitize import neutralize, strip_invisible


def _snippet(s: str, width: int = 100) -> str:
    s = strip_invisible(s).replace("\n", "\\n").replace("\t", " ").strip()
    return s if len(s) <= width else s[: width - 3] + "..."


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="injectguard",
        description="Heuristic prompt-injection / jailbreak detector for "
                    "untrusted text (stdlib only, deterministic).",
    )
    p.add_argument("files", nargs="*", help="input files (default: stdin)")
    p.add_argument("--json", action="store_true", dest="as_json",
                   help="emit the report as JSON")
    p.add_argument("--sanitize", action="store_true",
                   help="print neutralized text instead of a report")
    p.add_argument("--threshold", type=float, default=0.5,
                   help="risk threshold for the exit-code gate (default: 0.5)")
    a = p.parse_args(argv)

    try:
        if a.files:
            text = "\n".join(open(f, encoding="utf-8").read() for f in a.files)
        else:
            text = sys.stdin.read()
    except OSError as e:
        sys.stderr.write("injectguard: %s\n" % e)
        return 2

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
