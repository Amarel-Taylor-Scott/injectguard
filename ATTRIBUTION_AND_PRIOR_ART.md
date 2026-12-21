# Attribution, Prior Art, and Originality Notice

This repository contains **original, clean-room Python standard library implementations** released under the MIT License ([LICENSE](LICENSE)). No third-party source code, proprietary rule sets, or external model weights are copied or vendored into `injectguard/` or `tests/`.

| Concept Used | Foundational Author(s) / Standard | Reference | Our Implementation |
| --- | --- | --- | --- |
| Indirect Prompt Injection Threat Model | K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, M. Fritz (2023); OWASP GenAI Security Project | *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* (arXiv:2302.12173); OWASP LLM01 | Categorized heuristic regex scanning across `instruction_override`, `role_manipulation`, `system_exfiltration`, `tool_format_hijack`, and `override_markers` in `injectguard/patterns.py`. |
| Adversarial Prompt Override Taxonomy | F. Perez, I. Ribeiro (2022) | *Ignore Previous Prompt: Attack Techniques For Language Models* (NeurIPS ML Safety Workshop) | Line-indexed `Finding` extraction for goal-hijacking and prompt-leaking phrasing in `injectguard/scan.py`. |
| Invisible & Bidirectional Unicode Smuggling | N. Boucher, R. Anderson (2021); Unicode Consortium | *Trojan Source: Invisible Vulnerabilities*; Unicode Technical Standard #39 (*Unicode Security Mechanisms*) | Explicit zero-width, bidi-control, `Cf` category, and non-ASCII homoglyph ratio checks plus `strip_invisible()` in `injectguard/scan.py` and `injectguard/sanitize.py`. |
| Diminishing-Returns Signal Combination | J. Pearl (1988) | *Probabilistic Reasoning in Intelligent Systems* (Noisy-OR causal combination `1 - prod(1 - w_i)`) | Monotonic bounded risk aggregation in `injectguard/scan.py` (`score()`). |
| Data-Marking / Spotlighting Mitigation | K. Hines et al. (2024) | *Defending Against Indirect Prompt Injection Attacks With Spotlighting* (arXiv:2403.14720) | Best-effort `[untrusted] ` line prefixing for command-like lines in `injectguard/sanitize.py` (`neutralize()`). |

Please report any missing attribution or license notice issue via the repository issue tracker.
