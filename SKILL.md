---
name: injectguard
description: Pure-stdlib deterministic prompt-injection, Computer-Use screen/DOM stealth, and invisible-Unicode detector with 0-100 analog confidence quarantine scoring and RFC 8785 JCS SHA-256 receipts.
---

# injectguard

Use this skill to pre-screen untrusted text, scraped DOM/AOM trees, Computer-Use screen OCR captures, and external tool outputs for prompt-injection, role-manipulation, system-prompt exfiltration, chat-template hijack, CSS/DOM stealth hiding, Computer-Use action hijacks, and invisible-Unicode smuggling before ingesting into an LLM or analog Org Brain.

## Guarantees and Scope

- Pure Python 3.9+ standard library (`re`, `unicodedata`, `math`, `hashlib`, `hmac`, `json`): zero third-party dependencies, zero model calls, zero network requests, and zero API keys.
- Deterministic and idempotent: identical text or DOM inputs always produce identical `Finding` lists, `0-100` analog confidence scores, neutralized outputs, and RFC 8785 JCS SHA-256 digests.
- Continuous `0-100` analog quarantine manifold: `evaluate_screen_quarantine()` computes `screen_usable_confidence_0_100` against a `70.0` default usable confidence floor (`injectguard/config/screen_quarantine_grid.json`). Sub-`70.0` captures are retained in `retained_quarantine_manifold` with neutralized text and exact analog scores rather than discarded behind opaque binary drops.

## Deterministic CLI Workflow

```bash
# 1. Install offline with zero external dependencies
python3 -m pip install --no-deps --no-build-isolation .

# 2. Emit structured JSON findings and risk score for an untrusted file or stdin
injectguard untrusted_chunk.txt --json
cat tool_output.txt | injectguard --json

# 3. Evaluate a Computer-Use screen/DOM capture with 0-100 analog quarantine + RFC 8785 JCS receipt
injectguard dom_capture.html --screen-quarantine --usable-floor 70 --source-ref "screen://crm-tab"

# 4. Strip zero-width/bidi characters and prefix override/exfiltration lines with [untrusted]
injectguard untrusted_chunk.txt --sanitize

# 5. Run the full offline test suite
pytest -q
```

## Continuous `0-100` Analog Confidence & Quarantine Manifold

`evaluate_screen_quarantine(raw_text)` combines base and DOM/screen finding weights via noisy-OR diminishing returns (`1 - prod(1 - w_i)`), sets `screen_usable_confidence_0_100 = 100.0 - injection_risk_0_100`, and partitions captures at `default_usable_confidence_0_100 = 70.0`:

| `screen_usable_confidence_0_100` | Manifold Band | Deterministic Handling |
| --- | --- | --- |
| `85.0 - 100.0` | `usable_primary` | High-confidence grounded screen/text data; pass inside standard untrusted-data delimiters |
| `70.0 - 84.99` | `usable_primary` | Usable at default `70.0` floor; attach `receipt_sha256` provenance and `strip_invisible()` |
| `35.0 - 69.99` | `retained_quarantine_manifold` | Retain in analog quarantine manifold with `neutralized_text`; hold autonomous GUI clicks |
| `0.0 - 34.99` | `retained_quarantine_manifold` | Severe multi-signal contention (DOM hiding + override/hijack); require human handoff |

## Reference Files

- Overview and Python API: [README.md](README.md)
- Declarative screen quarantine grid: [injectguard/config/screen_quarantine_grid.json](injectguard/config/screen_quarantine_grid.json)
- LLM discovery manifest: [llms.txt](llms.txt)
- Literature citations and originality notice: [ATTRIBUTION_AND_PRIOR_ART.md](ATTRIBUTION_AND_PRIOR_ART.md)
- License terms: [LICENSE](LICENSE)
