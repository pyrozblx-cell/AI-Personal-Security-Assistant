# Module 15 — Product Guide

## Overview
The **AI Personal Security Assistant** is an educational prototype for inspecting suspicious URLs and SMS/email messages offline using transparent rule-based heuristics and optional offline statistical pattern models (`ENABLE_ML=false` by default).

## Core User Workflows
1. **Home / Analyzer:** Open `http://127.0.0.1:8000/`. Read the educational prototype notice before pasting content.
2. **Safe Built-in Examples:** Click **Legitimate URL**, **Lookalike URL**, **Everyday SMS**, or **Urgency / OTP lure** to populate the form safely without visiting any external link.
3. **URL Analysis:** Choose *A URL / website link*, paste a URL (never credentials/tokens), and click **Analyze**. Links are parsed strictly as text — never visited, fetched, or executed.
4. **Message / SMS Analysis:** Choose *A message / SMS / email text*, paste text, and click **Analyze**. Embedded URLs are extracted and inspected separately; embedded URL ML scores never alter the message score.
5. **Reading Results:**
   - **Risk badge & meter:** Displays `low`, `medium`, or `high` alongside a `0–100` indicator bar.
   - **Score breakdown:** Separates heuristic baseline, ML contribution (`+delta`), and critical safety floor adjustments (`floor +N`, never counted as ML).
   - **Analysis mode & model statuses:** Shows `heuristic_only`, `hybrid_partial_ml`, or `hybrid_heuristic_ml`, plus individual model statuses (`disabled`, `loaded`/`evaluated`, `unavailable`, `skipped_invalid_input`, `skipped_no_urls`, `inference_error`).
   - **Explainable factors:** Tags each finding as `heuristic` or `ml`, severity, and whether it enforced a critical safety floor or was excluded from score.
   - **Disclaimer:** Always displayed beneath the findings summary.
6. **States & Reliability:** Includes live character counter (`0 / 10,000`), **Clear** button, loading indicator (`Analyzing…`), 15-second request timeout (`AbortController`), structured error alerts with `Reference ID` (`X-Request-ID`), and safe DOM rendering (`textContent` / `createElement` only).
7. **Optional History (`ENABLE_AUTH=true`):** Authenticated users can register/login via `/api/auth/*` and view/delete digest-only metadata via `/api/history`. Guest mode stores nothing.
