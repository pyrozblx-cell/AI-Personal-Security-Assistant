# Module 22 — Module 21 Test Gap Audit

- **Previous count:** `11` test functions (multiple requirements bundled inside single functions).
- **Updated count:** **`25` distinct, individually named test functions** (`test_01_*` through `test_25_*`) in `backend/tests/test_module21_intake.py`.
- **Added explicit standalone coverage for:**
  - Unknown vs. invalid ISO region codes (`test_05`, `test_06`)
  - Exact vs. normalized duplicate separation (`test_08`, `test_09`)
  - Missing vs. invalid labels (`test_10`, `test_11`)
  - Phone vs. OTP/account/email redaction (`test_15`, `test_16`)
  - Insufficient regional coverage (`test_21`) vs. insufficient row count (`test_22`)
  - Valid 3-region candidates still requiring manual approval (`test_23`)
  - Redistribution and commercial-use restrictions (`test_24`)
- **Validation rules weakened?** **No.** Zero production rules weakened.
