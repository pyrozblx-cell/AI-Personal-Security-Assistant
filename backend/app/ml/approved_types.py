"""Hardcoded caller-side allowlists for skops-reported untrusted types.

Kept in a lightweight module with zero heavy imports so runtime security checks
never pull in pandas, NumPy, scikit-learn, or skops unless ML inference is enabled.
Never allow metadata.json to authorize types outside these allowlists.
"""

APPROVED_MODEL_TYPES: dict[str, frozenset[str]] = {
    "url-classification": frozenset(
        {"sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor"}
    ),
    "scam-detection": frozenset(
        {
            "sklearn.calibration._CalibratedClassifier",
            "sklearn.calibration._SigmoidCalibration",
        }
    ),
}
