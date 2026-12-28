# Module 19 — Dataset Provenance & SHA-256 Verification

All SHA-256 digests below are verified directly against GitHub Actions run [`52151254480`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52151254480) `dataset-provenance/*.json`. Raw dataset binaries are excluded from Git via `.gitignore`.

| Dataset ID | License | Verified SHA-256 | Retrieval / Source |
| :--- | :--- | :--- | :--- |
| `uci_sms_spam_228` | CC BY 4.0 | `1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3` | https://archive.ics.uci.edu/dataset/228/sms+spam+collection |
| `mendeley_dataset_5971` | CC BY 4.0 | `9bbf3188fdad81495d8e82825648b9b63b53fc86841a3d26c02629990b233cc3` | https://data.mendeley.com/datasets/f45bkkt8pr |
| `imc25_smishing_en` | CC BY 4.0 | `1bbd1e9e82c3ea023112207b80da268a5c4a07d2353c2b0898360ab037fa9a64` | `datasets/provenance/imc25_smishing.json` |
| `hf_sms_sample_10k_benign` | MIT | `e5133915120cac8adb2cb5baff0ec9c96658fab961d943c32e11d757d0f222d9` | https://huggingface.co/datasets/gandharvbakshi/SMS-dataset-sample-10k |
| `zenodo_25485809` | CC BY 4.0 | `9f644f15c860199e16ac1235b414537766a3ee27b26593499470f9db5849367a` | https://doi.org/10.5281/zenodo.25485809 |
| `junioralive_india_spam` *(rejected)* | MIT | `e6a28126d1c4ec9d805a10cd89f2de2bb63650532102e9f35ab05c909c3a79f3` | https://github.com/junioralive/india-spam-sms-classification |

## Reproduction
- Machine-readable validation: `backend/app/ml/module19_dataset_audit.py` + `datasets/provenance/module19_registry.json`.
- Zero raw SMS messages, phone numbers, or email addresses are stored in `module19_registry.json` or any Module 19 doc.
