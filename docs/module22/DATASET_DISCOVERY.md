# Module 22 — Additional Dataset Discovery

Expanded search targeting non-synthetic, open-licensed (`CC BY 4.0`, `MIT`, `Apache-2.0`) **delivery, logistics, payment-gateway, and banking transactional SMS**:

| Category | Findings | Decision |
| :--- | :--- | :--- |
| **Delivery / logistics SMS (non-synthetic, open license)** | No standalone verified non-synthetic open-licensed corpus found; existing guides recommend programmatic templates (excluded from real-world evidence) or extracting keywords from UCI (`61` txn rows only) | `ACCESS_REQUIRED` / none accepted |
| **Payment-gateway / UPI SMS (non-synthetic)** | `Ranjit0034/finee-dataset` (`Apache-2.0`, `IN`) mixes `2,419` claimed real rows untagged with `150,100` synthetic rows; `rc-mathew/upi-transaction-narrations-synthetic` is `100%` synthetic | `CONDITIONAL` (`finee`), `REJECT` (`rc-mathew`) |
| **Banking/intent datasets (`Bank77`, etc.)** | Conversational banking *app intents*, not real carrier-delivered transactional SMS messages | Not eligible |
| **Historical SMS corpora (`UCI`, `Mendeley 5971`, `ExAIS/KTU`)** | Already audited in Modules 19–21; `zenodo_25485809` remains reserved evaluation-only | Unchanged |

**Total unique SMS dataset sources investigated across Modules 19–22:** **`19`**.
