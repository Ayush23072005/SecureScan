"""Unit tests for lexical URL feature extraction and URL sanitization."""

from __future__ import annotations

from ml.feature_extraction import (
    FEATURE_NAMES,
    build_human_explanation,
    detect_risk_indicators,
    extract_hostname,
    extract_registrable_domain,
    extract_url_features,
    features_to_vector,
    sanitize_url_for_storage,
)


def test_feature_vector_dimensions_and_keys() -> None:
    url = "https://example.com/account/overview?tab=security"
    feats = extract_url_features(url)
    assert set(feats.keys()) == set(FEATURE_NAMES)
    vec = features_to_vector(feats)
    assert len(vec) == len(FEATURE_NAMES)
    assert feats["is_https"] == 1.0
    assert feats["has_ip_address"] == 0.0


def test_handles_malformed_and_missing_scheme_safely() -> None:
    for sample in ["", "   ", "example.com/login", "http://[invalid-ipv6", "notaurl::://???"]:
        feats = extract_url_features(sample)
        assert len(feats) == len(FEATURE_NAMES)
        assert all(isinstance(v, float) for v in feats.values())


def test_detects_ip_userinfo_punycode_and_brand_signals() -> None:
    ip_url = "http://192.168.10.25/paypal/login?verify=1#frag"
    ip_feats = extract_url_features(ip_url)
    assert ip_feats["has_ip_address"] == 1.0
    assert ip_feats["brand_keyword_count"] >= 1.0
    assert ip_feats["suspicious_keyword_count"] >= 2.0
    assert ip_feats["has_fragment"] == 1.0

    userinfo_url = "https://user:secret@xn--pple-43d.example.invalid/auth"
    ui_feats = extract_url_features(userinfo_url)
    assert ui_feats["has_userinfo"] == 1.0
    assert ui_feats["has_punycode"] == 1.0
    indicators = detect_risk_indicators(ui_feats, userinfo_url)
    codes = {i.code for i in indicators}
    assert "URL_USERINFO" in codes
    assert "PUNYCODE_IDN" in codes


def test_https_does_not_suppress_explanation_disclaimer() -> None:
    url = "https://login-verify-paypal.example.invalid/update"
    feats = extract_url_features(url)
    indicators = detect_risk_indicators(feats, url)
    explanation = build_human_explanation("Likely phishing", 92.0, indicators, feats)
    assert "not a guarantee" in explanation.lower()
    assert "does not guarantee site legitimacy" in explanation.lower()


def test_sanitize_url_for_storage_redacts_sensitive_parts() -> None:
    raw = "https://admin:supersecret@portal.example.com/reset?token=abc123&email=a@b.com#section1"
    redacted = sanitize_url_for_storage(raw)
    assert "supersecret" not in redacted
    assert "abc123" not in redacted
    assert "a@b.com" not in redacted
    assert "section1" not in redacted
    assert "[REDACTED]" in redacted
    assert "portal.example.com/reset" in redacted


def test_registrable_domain_extraction() -> None:
    assert extract_hostname("https://sub.login.example.com:8443/path") == "sub.login.example.com"
    assert extract_registrable_domain("https://sub.login.example.com/path") == "example.com"
    assert extract_registrable_domain("https://mail.service.co.uk/inbox") == "service.co.uk"
