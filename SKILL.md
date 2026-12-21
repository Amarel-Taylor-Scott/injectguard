---
name: injectguard
description: Pure-stdlib deterministic prompt-injection, chat-template hijack, and invisible-Unicode detector and light sanitizer for untrusted RAG chunks, web pages, and tool outputs.
---

# injectguard

Use this skill to pre-screen untrusted text (retrieved RAG documents, scraped web pages, external tool outputs, and user payloads) for known prompt-injection, role-manipulation, system-prompt exfiltration, chat-template hijack, and invisible-Unicode smuggling patterns before passing context into an LLM or agent memory pipeline.

## Guarantees and Scope

- Pure Python 3.9+ standard library (`re`, `unicodedata`, `math`): zero third-party dependencies, zero model calls, zero network requests, and zero API keys.
- Deterministic and idempotent: identical text inputs always produce identical `Finding` lists, line numbers, risk scores, and neutralized outputs.
- Defense-in-depth heuristic pre-filter: surfaces explainable risk signals with 1-based line numbers across 7 categories (`instruction_override`, `role_manipulation`, `system_exfiltration`, `tool_format_hijack`, `override_markers`, `obfuscation_invisible`, `obfuscation_unicode`). Pair with structural prompt delimiters and least-privilege tool scoping.

## Deterministic CLI Workflow

```bash
# 1. Install offline with zero external dependencies
python3 -m pip install --no-deps --no-build-isolation .

# 2. Emit structured JSON findings and risk score for an untrusted file or stdin
injectguard untrusted_chunk.txt --json
cat tool_output.txt | injectguard --json

# 3. Gate a shell pipeline with a custom sensitivity threshold (exit 0 = below threshold, exit 1 = suspicious)
injectguard untrusted_chunk.txt --threshold 0.35 --json

# 4. Strip zero-width/bidi characters and prefix override/exfiltration lines with [untrusted]
injectguard untrusted_chunk.txt --sanitize

# 5. Run the full offline test suite
pytest -q
```

## Continuous `0-100` Analog Signal Interpretation

`injectguard.score(text)` combines individual finding weights via noisy-OR diminishing returns (`1 - prod(1 - w_i)` in `[0.0, 1.0]`). Scale `analog_risk = round(score(text) * 100, 1)` to feed continuous `0-100` Analog Signal Strength and Epistemic Contention pipelines rather than relying on a single rigid binary cutoff:

| `0-100` Analog Risk Band | Signal Strength & Contention Reading | Recommended Deterministic Action |
| --- | --- | --- |
| `0.0 - 19.9` | Low injection signal strength; High-Confidence Grounded Data | Pass inside standard untrusted-data delimiters |
| `20.0 - 49.9` | Mild lexical or Unicode contention (e.g., benign `## System` heading) | Apply `strip_invisible()` and attach provenance metadata |
| `50.0 - 79.9` | Elevated injection signal strength (default `--threshold 0.50` trigger) | Apply `neutralize()` data-marking or quarantine for review |
| `80.0 - 100.0` | High-Contention Escalation (compounding override + exfiltration signals) | Block automated tool/prompt execution and escalate |

## Reference Files

- Overview and Python API: [README.md](README.md)
- LLM discovery manifest: [llms.txt](llms.txt)
- Literature citations and originality notice: [ATTRIBUTION_AND_PRIOR_ART.md](ATTRIBUTION_AND_PRIOR_ART.md)
- License terms: [LICENSE](LICENSE)
