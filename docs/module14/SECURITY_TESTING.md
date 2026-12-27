# Module 14 — Security & Adversarial Testing Summary

Test suites:
- `backend/tests/test_module14_unicode_eval.py` (`64` tests)
- `backend/tests/test_module13_validation.py` (`15` tests)
- Full repository suite on Ubuntu CI run [`52139098903`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52139098903): **`429` passed, `0` failed, `0` skipped**.

## Coverage Matrix
- **Unicode phishing obfuscation & homoglyphs:** Cyrillic/Greek mixed-script detection (`pаypal`, `DΕBIT`), confusable folding strictly inside mixed-script Latin tokens, telemetry counts.
- **Zero-width & unusual whitespace:** `\u200b`, `\u200d`, `\u00a0`, `\u1680`, `\u202f` stripping and folding; verified idempotency across all 5 ablation modes (`A_original`–`E_full`).
- **Control characters & malformed Unicode:** `\x07` stripping and lone-surrogate replacement (`\ud800`, `\udfff`) without raising encoding exceptions.
- **Safe leetspeak vs benign financial/OTP preservation:** folds obfuscated `URG3NT`/`l0cked` while leaving OTPs (`482910`), amounts (`$25.00`), order IDs (`#48291`), flight codes (`AB1234`), network labels (`5G`), URLs, and emails untouched.
- **Legitimate multilingual preservation:** pure Cyrillic, Greek, Lithuanian, French, Spanish, Bengali, Kannada, and Devanagari samples remain unaltered with `has_confusable_substitution=False` and `is_mixed_script=False`.
- **Leakage-detection proof tests:** deliberate exact/normalized duplicates, template-group duplicates, and source-level overlaps all trigger `zero_leakage=False` / `zero_source_leakage=False`.
- **API & runtime security invariants:**
  - Zero-width/whitespace-only input still returns `HTTP 422`.
  - Oversized Unicode payloads still return `HTTP 413`.
  - PII-safe telemetry never emits raw email addresses or phone numbers.
  - `MESSAGE_MODEL_SPEC.supported_versions` remains strictly `frozenset({"msg-v1.0.0"})`.
  - Zero heavy ML imports (`numpy`, `pandas`, `sklearn`, `skops`) when importing `unicode_norm` or `module14_sms_experiments`.
  - Live FastAPI E2E with `ENABLE_ML=true` and independent SHA-256 pins passed (`E2E_LIVE_VALIDATION_OK`, `REAL_FRONTEND_RENDER_OK`).
  - **Combining marks & ReDoS safety:** multi-mark sequences in Vietnamese, Arabic, Devanagari, and decomposed Latin are preserved intact (zero characters deleted); Zalgo-style excessive runs are flagged via telemetry; repeated-character normalization completes well under 2 seconds.
  - **Adversarial API payloads:** missing fields, unexpected types, malformed JSON, and 500-digit JSON integers are safely rejected (`HTTP 422`/`400`); encoded and nested URLs complete safely without crashing (`HTTP 200`).
  - Secrets/hygiene scan passed across `104` tracked files; hardened Docker container (`UID=10001`, read-only rootfs, `cap_drop ALL`) passed `DOCKER_SMOKE_TEST_OK`.
