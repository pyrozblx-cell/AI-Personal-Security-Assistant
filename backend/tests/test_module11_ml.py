"""Unit tests for Module 11 v2 domain/path features, Wilson CIs, and val-only threshold tuning."""

import numpy as np

from app.ml.features_v2 import (
    URL_FEATURE_NAMES_V2,
    URL_FEATURE_NAMES_V2_NO_HTTPS,
    extract_url_feature_matrix_v2,
    extract_url_features_v2,
)
from app.ml.module11_experiments import tune_threshold_on_validation, wilson_ci


def test_features_v2_separates_domain_path_and_underscores():
    feat = extract_url_features_v2("https://www.wikipedia.org/wiki/Security_canary_e2e_101")
    assert feat["host_num_digits"] == 0.0
    assert feat["path_num_digits"] == 4.0
    assert feat["path_num_underscores"] == 3.0
    assert feat["path_depth"] == 2.0
    assert feat["has_non_official_brand_token"] == 0.0
    assert feat["has_leet_brand_token"] == 0.0
    benign_article = extract_url_features_v2("https://www.wikipedia.org/wiki/Python_programming_3")
    assert benign_article["path_has_suspicious_keyword"] == 0.0


def test_features_v2_keyword_token_boundary_avoids_substring_fps():
    benign = extract_url_features_v2("https://example.org/authoring/commandline/supporting-docs")
    assert benign["path_has_suspicious_keyword"] == 0.0
    lure = extract_url_features_v2("https://example.org/account/verify-login")
    assert lure["path_has_suspicious_keyword"] == 1.0


def test_features_v2_detects_leet_brand_tokens():
    spoof = extract_url_features_v2("https://g00gle-verify.example/auth")
    assert spoof["has_leet_brand_token"] == 1.0
    official = extract_url_features_v2("https://www.google.co.uk/search?q=python")
    assert official["has_non_official_brand_token"] == 0.0
    assert official["has_leet_brand_token"] == 0.0
    assert official["query_has_redirect_or_auth_param"] == 0.0


def test_features_v2_matrix_shapes_and_no_https_ablation():
    urls = ["https://example.org", "http://192.0.2.1/login.php?next=a"]
    m_all = extract_url_feature_matrix_v2(urls, URL_FEATURE_NAMES_V2)
    m_no = extract_url_feature_matrix_v2(urls, URL_FEATURE_NAMES_V2_NO_HTTPS)
    assert m_all.shape == (2, len(URL_FEATURE_NAMES_V2))
    assert m_no.shape == (2, len(URL_FEATURE_NAMES_V2) - 1)
    assert "is_https" not in URL_FEATURE_NAMES_V2_NO_HTTPS


def test_wilson_ci_bounds_and_edge_cases():
    assert wilson_ci(0, 0) == [0.0, 0.0]
    lo, hi = wilson_ci(8, 10)
    assert 0.4 < lo < 0.8 < hi <= 1.0
    lo0, hi0 = wilson_ci(0, 20)
    assert lo0 == 0.0 and 0.0 < hi0 < 0.25


def test_tune_threshold_respects_fpr_constraint_on_validation_data():
    y_val = np.asarray([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1])
    scores = np.asarray([0.1, 0.12, 0.15, 0.2, 0.22, 0.25, 0.3, 0.35, 0.4, 0.55, 0.65, 0.7, 0.8, 0.9, 0.95])
    tuned = tune_threshold_on_validation(y_val, scores, max_fpr=0.05)
    assert tuned["val_fpr"] <= 0.05
    assert tuned["threshold"] >= 0.55
    assert tuned["val_f1"] >= 0.9
