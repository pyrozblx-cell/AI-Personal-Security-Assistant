"""Module 14 tests: Unicode normalization, adversarial cases, multilingual safety, and leakage proof."""

import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.ml.module13_independent_eval import compute_leakage_counts
from app.ml.module14_sms_experiments import (
    compute_source_overlap_report,
    extract_obfuscation_feature_row,
    summarize_unicode_telemetry,
)
from app.ml.registry import MESSAGE_MODEL_SPEC
from app.ml.unicode_norm import NORMALIZATION_MODES, detect_scripts, normalize_unicode


def test_preserves_original_text_and_records_transforms():
    raw = "URG\u200b3NT: Verify p\u0430ypal\u1680\x07account"
    res = normalize_unicode(raw, mode="E_full")
    assert res.original_text == raw
    assert res.normalized_text != raw
    assert "strip_zero_width" in res.applied_transforms
    assert "normalize_unusual_whitespace" in res.applied_transforms
    assert "fold_mixed_script_confusables" in res.applied_transforms
    assert "strip_control_chars" in res.applied_transforms
    assert "fold_leetspeak_tokens" in res.applied_transforms
    assert res.removed_zero_width_count == 1
    assert res.removed_control_count == 1
    assert res.has_confusable_substitution is True
    assert res.leetspeak_tokens_folded >= 1


@pytest.mark.parametrize("mode", NORMALIZATION_MODES)
@pytest.mark.parametrize(
    "sample",
    [
        "",
        "   \t  \u00a0 ",
        "Your OTP is 482910 for INR 1,250.00. Do not share.",
        "URG\u200b\u200d3NT! p\u0430ypal \u0410ccount l0cked \x07 http://example.org",
        "MAX5 atsinaujins po 2 val. už EUR 8.50. “NERIBOK”",
        "ಸೂಪರ್ ಸರ್",
        "হাই, কেমন আছে?",
        "आपका ओटीपी 987654 है।",
        "D\u0395BIT card frozen — v3rify p@ssword at https://bit.ly/3fake",
        "a" * 300,
    ],
)
def test_unicode_normalization_is_strictly_idempotent(mode, sample):
    once = normalize_unicode(sample, mode=mode)
    twice = normalize_unicode(once.normalized_text, mode=mode)
    assert once.normalized_text == twice.normalized_text


def test_ablation_modes_apply_progressively():
    sample = "Ａ\u200bp\u0430ypal\x07l0cked"
    a = normalize_unicode(sample, mode="A_original")
    b = normalize_unicode(sample, mode="B_nfkc")
    c = normalize_unicode(sample, mode="C_nfkc_zw")
    d = normalize_unicode(sample, mode="D_nfkc_zw_confusables")
    e = normalize_unicode(sample, mode="E_full")

    assert a.normalized_text == sample and a.applied_transforms == ()
    assert "nfkc" in b.applied_transforms and "\u200b" in b.normalized_text
    assert "\u200b" not in c.normalized_text and "\u0430" in c.normalized_text
    assert "paypal" in d.normalized_text.lower()
    assert "\x07" not in e.normalized_text
    assert "locked" in e.normalized_text.lower()


def test_targeted_confusables_do_not_corrupt_legitimate_multilingual_text():
    samples = [
        "Привет, как дела?",
        "Καλημέρα, πώς είστε;",
        "Ačiū, jūsų sąskaita atnaujinta.",
        "Votre café et résumé sont prêts à mañana.",
        "আপনার অর্ডার পাঠানো হয়েছে।",
        "ನಿಮ್ಮ ಪಾವತಿ ಯಶಸ್ವಿಯಾಗಿದೆ.",
        "आपका आदेश भेज दिया गया है।",
    ]
    for msg in samples:
        res = normalize_unicode(msg, mode="E_full")
        assert res.has_confusable_substitution is False
        assert res.is_mixed_script is False
        assert res.normalized_text == msg


def test_safe_leetspeak_preserves_otps_amounts_urls_emails_and_codes():
    msg = (
        "OTP 482910 for $25.00 order #48291 flight AB1234 on 5G network. "
        "Info: https://example.org/order?id=3 user@example.org"
    )
    res = normalize_unicode(msg, mode="E_full")
    assert res.leetspeak_tokens_folded == 0
    assert "482910" in res.normalized_text
    assert "$25.00" in res.normalized_text
    assert "#48291" in res.normalized_text
    assert "AB1234" in res.normalized_text
    assert "5G" in res.normalized_text
    assert "https://example.org/order?id=3" in res.normalized_text
    assert "user@example.org" in res.normalized_text


def test_detect_scripts_flags_mixed_script_homographs():
    assert detect_scripts("p\u0430ypal") == ("CYRILLIC", "LATIN")
    assert detect_scripts("D\u0395BIT") == ("GREEK", "LATIN")
    assert detect_scripts("normal english text") == ("LATIN",)
    assert detect_scripts("123456") == ()


def test_malformed_unicode_and_long_inputs_handled_safely():
    bad = "Alert \ud800 verify \udfff now"
    res = normalize_unicode(bad, mode="E_full")
    assert "malformed_unicode_replaced" in res.applied_transforms
    res.normalized_text.encode("utf-8", errors="strict")

    long_sms = "hello " * 1600
    long_res = normalize_unicode(long_sms, mode="E_full")
    assert len(long_res.normalized_text) <= len(long_sms)


def test_invalid_mode_raises_value_error():
    with pytest.raises(ValueError, match="Unsupported normalization mode"):
        normalize_unicode("hello", mode="Z_invalid")  # type: ignore[arg-type]


def test_leakage_checks_catch_deliberate_duplicates_and_source_overlap():
    # Exact / normalized duplicate
    norm_leak = compute_leakage_counts(
        train_norms={"urgent verify account"},
        train_groups={"g_train"},
        eval_norms={"urgent verify account"},
        eval_groups={"g_eval"},
    )
    assert norm_leak["zero_leakage"] is False
    assert norm_leak["norm_overlap_count"] == 1

    # Template-group duplicate (different digits/URLs, same template)
    group_leak = compute_leakage_counts(
        train_norms={"otp is 111111"},
        train_groups={"tpl_otp"},
        eval_norms={"otp is 999999"},
        eval_groups={"tpl_otp"},
    )
    assert group_leak["zero_leakage"] is False
    assert group_leak["group_overlap_count"] == 1

    # Source-level overlap
    src_leak = compute_source_overlap_report(
        train_sources={"uci_2011", "hf_sample10k_benign"},
        eval_sources={"hf_sample10k_benign", "sms_gateway"},
    )
    assert src_leak["zero_source_leakage"] is False
    assert src_leak["source_overlap"] == ["hf_sample10k_benign"]

    src_clean = compute_source_overlap_report(
        train_sources={"uci_2011", "imc25_english"},
        eval_sources={"exais", "audr", "sms_gateway"},
    )
    assert src_clean["zero_source_leakage"] is True


def test_unicode_telemetry_is_pii_safe():
    tel = summarize_unicode_telemetry(
        ["Email me at private.person@example.org about p\u0430ypal\u200b"],
        mode="E_full",
    )
    assert tel["text_count"] == 1
    assert tel["confusable_substitution_texts"] == 1
    assert tel["removed_zero_width_chars"] == 1
    assert "private.person@example.org" not in repr(tel)


def test_unicode_normalization_does_not_bypass_api_validation_or_size_limits():
    app = create_app(Settings(enable_ml=False, max_request_body_bytes=2048))
    client = TestClient(app)

    # Zero-width / unusual whitespace only must still fail validation with 422.
    resp_empty = client.post(
        "/api/analyze",
        json={"content": "   \u00a0\t  ", "content_type": "message"},
    )
    assert resp_empty.status_code == 422

    # Oversized Unicode payload must still be rejected with 413.
    resp_big = client.post(
        "/api/analyze",
        json={"content": "p\u0430ypal " * 600, "content_type": "message"},
    )
    assert resp_big.status_code == 413

    # Active runtime model spec stays strictly on msg-v1.0.0.
    assert MESSAGE_MODEL_SPEC.supported_versions == frozenset({"msg-v1.0.0"})


def test_module14_modules_have_no_heavy_imports_at_top_level():
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; import app.ml.unicode_norm; import app.ml.module14_sms_experiments; "
                "bad = [m for m in ('numpy', 'pandas', 'sklearn', 'skops') if m in sys.modules]; "
                "assert not bad, f'Unexpected heavy imports: {bad}'"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_combining_marks_preserve_multilingual_text_and_flag_zalgo_telemetry():
    # Legitimate decomposed Vietnamese (2 combining marks per base vowel), Arabic
    # (shadda + fatha), Devanagari (nukta + vowel/anusvara), and decomposed Latin.
    legit_cases = [
        ("Tie\u0302\u0301ng Vie\u0323\u0302t", "Tiếng Việt"),
        ("o\u031b\u0300 a\u0306\u0323", "ờ ặ"),
        ("\u0634\u064e\u062f\u0651\u064e\u0629", "\u0634\u064e\u062f\u064e\u0651\u0629"),  # Arabic shadda + fatha (canonical ccc order)
        ("\u0915\u093c\u0947\u0902", "\u0915\u093c\u0947\u0902"),  # Devanagari nukta + matra + anusvara
        ("e\u0301cole", "école"),
    ]
    for raw, expected_nfkc in legit_cases:
        res = normalize_unicode(raw, mode="E_full")
        assert res.original_text == raw
        assert res.removed_combining_marks_count == 0
        assert res.suspicious_combining_mark_clusters == 0
        assert "flag_suspicious_combining_marks" not in res.applied_transforms
        assert res.normalized_text == expected_nfkc
        # Strictly idempotent
        assert normalize_unicode(res.normalized_text, mode="E_full").normalized_text == res.normalized_text

    # Zalgo-style excessive combining-mark stack (4+ consecutive Mn marks on Latin base)
    # is flagged in telemetry without blindly deleting characters.
    zalgo = "p\u0301\u0302\u0303\u0304a\u0300\u0301\u0302\u0303ypal"
    res = normalize_unicode(zalgo, mode="E_full")
    assert res.original_text == zalgo
    assert res.removed_combining_marks_count == 0
    assert res.suspicious_combining_mark_clusters == 2
    assert res.max_combining_mark_run == 4
    assert "flag_suspicious_combining_marks" in res.applied_transforms
    # Strictly idempotent
    res2 = normalize_unicode(res.normalized_text, mode="E_full")
    assert res2.normalized_text == res.normalized_text


def test_obfuscation_feature_row_bounds_and_signals():
    clean = extract_obfuscation_feature_row("Hey, see you at lunch tomorrow.")
    assert clean == [0.0, 0.0, 0.0, 0.0, 0.0, 0.0]

    obf = extract_obfuscation_feature_row("p\u0430y\u200bp\u0301\u0302\u0303\u0304al \x07 l0cked")
    assert len(obf) == 6
    assert all(0.0 <= val <= 1.0 for val in obf)
    assert obf[0] == 1.0  # is_mixed_script
    assert obf[1] == 1.0  # has_confusable_substitution
    assert obf[2] > 0.0  # zero-width
    assert obf[3] > 0.0  # suspicious combining-mark cluster telemetry
    assert obf[4] > 0.0  # control chars
    assert obf[5] > 0.0  # leetspeak


def test_api_handles_adversarial_json_nested_encoded_urls_and_repeated_chars():
    import time

    app = create_app(Settings(enable_ml=False, rate_limit_requests=100))
    client = TestClient(app)

    # Missing fields & unexpected types
    assert client.post("/api/analyze", json={}).status_code == 422
    assert client.post("/api/analyze", json={"content": 12345, "content_type": "url"}).status_code == 422
    assert client.post("/api/analyze", json={"content": ["x"], "content_type": "message"}).status_code == 422

    # Extremely large numeric JSON value
    huge = client.post(
        "/api/analyze",
        content='{"content": ' + ("9" * 500) + ', "content_type": "url"}',
        headers={"Content-Type": "application/json"},
    )
    assert huge.status_code in {400, 422}

    # Malformed JSON
    bad_json = client.post(
        "/api/analyze",
        content='{"content": "hello",',
        headers={"Content-Type": "application/json"},
    )
    assert bad_json.status_code in {400, 422}

    # Encoded and nested URLs safely analyzed without crashing
    for url in (
        "https://example.org/login?next=https%3A%2F%2Fevil.example%2Fphish",
        "https://paypal.com@evil.example/https://safe.example/verify",
    ):
        resp = client.post("/api/analyze", json={"content": url, "content_type": "url"})
        assert resp.status_code == 200
        assert 0 <= resp.json()["score"] <= 100

    # Repeated-character normalization completes quickly (no catastrophic backtracking)
    start = time.monotonic()
    rep_res = normalize_unicode("a\u0301\u0302\u0303\u0304" * 500 + "\u200b" * 500 + "0" * 500, mode="E_full")
    elapsed = time.monotonic() - start
    assert elapsed < 2.0
    assert rep_res.removed_zero_width_count == 500
    assert rep_res.removed_combining_marks_count == 0
    assert rep_res.suspicious_combining_mark_clusters == 500
