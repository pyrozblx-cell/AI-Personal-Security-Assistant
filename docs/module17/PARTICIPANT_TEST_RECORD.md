# Module 17 — Manual Participant Testing Record (Template)

**Human Testing Status:** **PENDING — 0 actual participants tested.**

> Do **not** populate this table with invented, simulated, or assumed participant responses. Fill rows **only** after voluntary adult participants complete the tasks in [USABILITY_TEST_PROTOCOL.md](USABILITY_TEST_PROTOCOL.md) using the synthetic scenarios in `backend/tests/fixtures/module17/scenarios.json`.

## Privacy Checklist (Confirm Before Recording Any Row)
- [ ] No names, emails, phone numbers, IPs, or identifying details recorded.
- [ ] Participant confirmed voluntary consent and used **only** project-provided synthetic scenarios.
- [ ] Zero real passwords, OTPs, banking credentials, or private messages were submitted.

---

## Blank Participant Recording Table

| Anonymous ID | Test Date (YYYY-MM-DD) | Scenario IDs Attempted | Task Status (`Completed` / `With confusion` / `Not completed`) | Understood Risk Explanation? (`Yes` / `Partial` / `No`) | Misunderstood Any Warning? (`Yes` / `No` — note which) | Confusing UI Elements | Reproducible Defects (steps) | Optional Anonymous Feedback |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `P01` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ |
| `P02` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ |
| `P03` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ |
| `P04` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ |
| `P05` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ |

---

## Aggregate Summary (Complete Only After Real Sessions)

- **Actual participants completed:** `0` (pending)
- **Tasks completed without confusion:** _pending_
- **Participants who misinterpreted a low-risk score as "safe":** _pending_
- **Participants who misinterpreted a high-risk score as "proven fraud":** _pending_
- **Reproducible defects filed:** _pending_

## Instructions to Complete Later
1. Recruit 5–10 voluntary adult participants (mix of non-security backgrounds preferred).
2. Run the app locally with `APP_ENV=development python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`.
3. Follow [USABILITY_TEST_PROTOCOL.md](USABILITY_TEST_PROTOCOL.md) step by step using `M17-01` through `M17-10`.
4. Enter each anonymous session into the table above and update [FINAL_REPORT.md](FINAL_REPORT.md).
5. Reproduce, add a regression test for, and minimally fix any UI/clarity defects discovered.
