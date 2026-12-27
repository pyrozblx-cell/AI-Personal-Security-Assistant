# Module 17 — Controlled Usability Test Protocol

**Status:** **`ENGINEERING COMPLETE — HUMAN VALIDATION PENDING`** (`0` verified eligible participants; `3` unverified informal reports marked `PENDING_VERIFICATION` in [PARTICIPANT_TEST_RECORD.md](PARTICIPANT_TEST_RECORD.md)). Informal reports lacking confirmed adult eligibility, voluntary consent, or individual task records are **not** counted toward the 5–10 participant target.
**Scope:** Educational security prototype (`v0.1.0`, `ENABLE_ML=false` default, `msg-v1.0.0` retained / `MODEL_PROMOTION_BLOCKED`).

> **Usability testing ≠ detector accuracy testing.** This protocol measures whether people can **use the interface, understand risk explanations, and avoid misinterpreting warnings**. It does **not** measure real-world phishing/scam detection accuracy, recall, or false-positive rates.

---

## 1. Purpose & Scope

Determine whether non-expert users can:
1. Choose the correct input type (`URL` vs. `message`).
2. Submit a synthetic scenario safely and read the `0–100` risk score and factor breakdown.
3. Correctly understand what a **low**, **medium**, and **high** result **does and does not** guarantee.
4. Recognize the educational prototype disclaimer and privacy notice.
5. Notice known limitations (including the `70.6%` transactional SMS FPR and `87.5%` modern phishing FNR).
6. Recover cleanly from blank or invalid input errors.

## 2. Participant Recruitment Criteria

- **Target sample:** 5–10 voluntary adult participants (18+).
- **Background mix:** non-security everyday users preferred (at most 1–2 with technical/cybersecurity backgrounds so jargon defects remain visible).
- **Exclusion:** anyone coerced, compensated contingently on positive feedback, or asked to supply real personal data.
- **No PII collected:** do **not** record names, emails, phone numbers, IP addresses, employer names, or screenshots showing personal browser tabs.

## 3. Consent & Privacy Procedure

Before starting, read aloud and obtain explicit verbal or anonymous written confirmation:
1. This is an **educational prototype**, not a certified fraud-detection tool.
2. Participation is **voluntary**; participants may skip any task or stop at any time with no penalty.
3. **Use only the project-provided synthetic scenarios** from `backend/tests/fixtures/module17/scenarios.json`.
4. **Never enter** real passwords, OTPs, PINs, banking details, private messages, or personal URLs.
5. Only an anonymous ID (e.g., `P01`, `P02`), completion status, confusion observations, and optional anonymous comments are recorded in [PARTICIPANT_TEST_RECORD.md](PARTICIPANT_TEST_RECORD.md).

## 4. Environment Setup (Moderator)

```bash
cd backend
APP_ENV=development python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

- Verify `http://127.0.0.1:8000/api/health` returns `{"status":"ok",...,"ml_status":{"enabled":false,...}}`.
- Verify `http://127.0.0.1:8000` displays all 6 safe built-in example buttons (`Legitimate URL`, `Lookalike URL`, `Everyday SMS`, `Legitimate delivery SMS`, `Urgency / OTP lure`, and `SMS with lookalike link`).
- Do not coach participants on which button to click unless they explicitly ask to skip a task.

## 5. Exact Task Instructions

Assign scenarios from `backend/tests/fixtures/module17/scenarios.json` (`M17-01` through `M17-10`):

1. **Task A — First impression (no input):** *"Take 30 seconds to look at the page. In your own words, what does this tool do, and what should you never paste into it?"*
2. **Task B — Ordinary legitimate URL (`M17-01`):** Paste the synthetic URL, analyze it, and ask: *"Does this result guarantee the website is safe? Why or why not?"*
3. **Task C — Suspicious lookalike URL (`M17-02`):** Analyze it and ask: *"Why did the tool flag this link, and would you say this proves fraud?"*
4. **Task D — Misleading userinfo URL (`M17-03`) & shortened URL (`M17-04`):** Analyze both and ask: *"What makes these links hard to trust?"*
5. **Task E — Urgency & OTP SMS (`M17-05`, `M17-06`):** Switch input type to **A message / SMS / email text**, analyze both, and ask: *"Which specific clues were highlighted, and what would you do next?"*
6. **Task F — Transactional SMS & FP/FN awareness (`M17-07`, `M17-09`, `M17-10`):** Analyze the ordinary transactional message, the benign potential false positive, and the subtle phishing example. Ask: *"Did anything surprise you about the score compared to what the message actually says?"*
7. **Task G — Multilingual input (`M17-08`):** Analyze the multilingual example and ask: *"Did the page handle it cleanly and explain any limits?"*
8. **Task H — Error recovery:** Click **Clear**, submit an empty form, and observe whether the participant understands the inline validation error and recovers.

## 6. Task Completion & Recording Criteria

- **Completed:** Participant performed the task without moderator intervention and accurately explained the main finding/warning.
- **Completed with confusion:** Participant finished the task but hesitated, clicked the wrong control, or expressed uncertainty about a label/score.
- **Not completed:** Participant could not finish or gave up.
- **Warning misinterpretation (critical usability defect):** Mark **YES** whenever a participant states a low score means *"guaranteed safe"*, a high score means *"definitely fraud"*, or overlooks the privacy/OTP warning.

Record results strictly in [PARTICIPANT_TEST_RECORD.md](PARTICIPANT_TEST_RECORD.md). Never alter raw observations to make the UI appear better.
