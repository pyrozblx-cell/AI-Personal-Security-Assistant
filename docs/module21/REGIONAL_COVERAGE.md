# Module 21 — Regional Coverage

**Immutable readiness targets:** `>= 3,000` eligible unique legitimate transactional SMS rows, `>= 3` verified ISO 3166-1 alpha-2 regions, `>= 500` rows per region.

| Region (ISO 3166-1 alpha-2) | Training-Eligible Verified Rows | Reserved Eval-Only Rows | Status |
| :--- | ---: | ---: | :--- |
| `IN` | `0` | `0` | Awaiting `SMSDHL` / `FinEE` outreach (`NOT_SENT`) |
| `BD` | `0` | `0` | Unverified transactional/human provenance |
| `MW` | `0` | `0` | `< 500` core normal rows (`zenodo_14607454`) |
| `NG` | `0` | `443` (`exais`) | Reserved evaluation-only |
| `EU` | `0` | `190` (`audr`) | Reserved evaluation-only |
| `US` / `CA` | `0` | `0` | No open-licensed non-synthetic corpus found |

**Current decision:** **`DATA_INSUFFICIENT`** (`0 / 3,000` rows, `0 / 3` qualifying regions).
