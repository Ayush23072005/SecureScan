"""Shared lexical URL feature extraction module used identically in training and inference.

All analysis is performed strictly on the URL string itself. No network requests,
DNS lookups, socket connections, or URL fetches are ever performed.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "confirm",
    "banking",
    "wallet",
    "password",
    "credential",
    "recover",
    "unlock",
    "suspended",
    "urgent",
    "invoice",
    "billing",
    "webscr",
    "cmd",
    "token",
    "auth",
    "sso",
)

BRAND_KEYWORDS: tuple[str, ...] = (
    "paypal",
    "apple",
    "microsoft",
    "google",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "hsbc",
    "dropbox",
    "adobe",
    "linkedin",
    "github",
    "coinbase",
    "binance",
    "dhl",
    "fedex",
    "usps",
    "steam",
    "outlook",
    "office365",
    "discord",
    "yandex",
    "roblox",
    "telegram",
    "icloud",
    "metamask",
    "twitch",
    "spotify",
    "amex",
    "docusign",
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "rb.gy",
        "urlz.fr",
        "lstu.fr",
        "pxlme.me",
        "keepo.io",
        "tiny.cc",
        "shorturl.at",
    }
)

FREE_HOSTING_SUFFIXES: tuple[str, ...] = (
    ".web.app",
    ".firebaseapp.com",
    ".netlify.app",
    ".workers.dev",
    ".pages.dev",
    ".vercel.app",
    ".webflow.io",
    ".godaddysites.com",
    ".blogspot.com",
    ".000webhostapp.com",
    ".herokuapp.com",
    ".duckdns.org",
    ".github.io",
    "sites.google.com",
    "tribelio.page",
    ".tribelio.page",
)

RISKY_TLDS: tuple[str, ...] = (
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "work",
    "click",
    "link",
    "zip",
    "mov",
    "buzz",
    "rest",
    "cfd",
    "sbs",
)

SPECIAL_CHARS = set("!@#$%^&*()_+-=[]{}|;:'\",.<>?/\\~`")
REPEATED_CHAR_PATTERN = re.compile(r"(.)\1{3,}")
PERCENT_ENCODING_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")
SCHEME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "num_special_chars",
    "num_subdomains",
    "num_query_params",
    "num_path_segments",
    "has_ip_address",
    "has_userinfo",
    "has_percent_encoding",
    "suspicious_keyword_count",
    "has_punycode",
    "is_https",
    "char_entropy",
    "digit_ratio",
    "has_long_domain_label",
    "has_repeated_chars",
    "has_fragment",
    "brand_keyword_count",
    "has_risky_tld",
    "letter_ratio",
    "has_double_slash_in_path",
    "max_domain_label_length",
    "tld_length",
    "has_shortener_domain",
    "has_free_hosting_domain",
    "vowel_ratio",
    "max_consonant_streak",
    "domain_digit_ratio",
    "domain_num_hyphens",
    "domain_num_dots",
    "domain_char_entropy",
    "domain_suspicious_keyword_count",
    "path_suspicious_keyword_count",
)


@dataclass(frozen=True)
class RiskIndicator:
    code: str
    label: str
    severity: str  # "low" | "medium" | "high"
    detail: str


def _safe_normalize_url(raw_url: str) -> tuple[str, bool]:
    """Normalize a raw URL string safely without any network interaction."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return "", False
    has_scheme = bool(SCHEME_PATTERN.match(cleaned))
    candidate = cleaned if has_scheme else f"http://{cleaned}"
    return candidate, has_scheme


def _extract_host_and_port(netloc: str) -> tuple[str, bool]:
    """Extract hostname and whether userinfo (@) is present in netloc."""
    has_userinfo = "@" in netloc
    host_part = netloc.rsplit("@", 1)[-1] if has_userinfo else netloc

    # Handle bracketed IPv6 literals e.g. [::1]:8080
    if host_part.startswith("["):
        end_bracket = host_part.find("]")
        if end_bracket != -1:
            return host_part[1:end_bracket].lower(), has_userinfo
    if ":" in host_part:
        host_part = host_part.split(":", 1)[0]
    return host_part.strip().lower(), has_userinfo


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is a literal IPv4 or IPv6 address."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of characters in a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        6,
    )


def extract_hostname(raw_url: str) -> str:
    """Safely extract lowercase hostname from a URL string."""
    candidate, _ = _safe_normalize_url(raw_url)
    if not candidate:
        return ""
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return ""
    hostname, _ = _extract_host_and_port(parsed.netloc)
    return hostname


def extract_registrable_domain(raw_url: str) -> str:
    """Heuristic registrable domain (eTLD+1 approximation) for domain-aware splitting.

    Purely string-based so it requires no external public suffix list downloads.
    """
    hostname = extract_hostname(raw_url).rstrip(".")
    if not hostname or _is_ip_address(hostname):
        return hostname
    parts = [p for p in hostname.split(".") if p]
    if len(parts) <= 2:
        return hostname
    # Handle common two-part public suffixes such as .co.uk, .com.au, .org.uk
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_url_features(raw_url: str) -> dict[str, float]:
    """Extract deterministic lexical features from a URL string.

    Uses the exact same logic for ML training, validation, and live API inference.
    """
    raw_clean = (raw_url or "").strip()
    candidate, has_explicit_scheme = _safe_normalize_url(raw_clean)

    scheme = ""
    netloc = ""
    path = ""
    query = ""
    fragment = ""

    if candidate:
        try:
            parsed = urlsplit(candidate)
            scheme = (parsed.scheme or "").lower() if has_explicit_scheme else ""
            netloc = parsed.netloc or ""
            path = parsed.path or ""
            query = parsed.query or ""
            fragment = parsed.fragment or ""
        except ValueError:
            # Malformed IPv6 or invalid brackets: fall back to basic string stats
            netloc = raw_clean

    hostname, has_userinfo = _extract_host_and_port(netloc)
    is_ip = _is_ip_address(hostname)

    # Internationalized domain handling (punycode / non-ASCII)
    has_non_ascii_host = any(ord(ch) > 127 for ch in hostname)
    ascii_host = hostname
    if has_non_ascii_host:
        try:
            ascii_host = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            ascii_host = hostname

    has_punycode = int("xn--" in ascii_host or "xn--" in raw_clean.lower() or has_non_ascii_host)

    # Strip leading 'www.' when computing structural domain features so apex and www
    # variants of the same domain (e.g. youtube.com vs www.youtube.com) are treated consistently.
    core_host = ascii_host[4:] if not is_ip and ascii_host.startswith("www.") else ascii_host
    core_labels = [lbl for lbl in core_host.split(".") if lbl]

    if is_ip:
        num_subdomains = 0
        tld = ""
    elif len(core_labels) >= 2:
        num_subdomains = max(0, len(core_labels) - 2)
        tld = core_labels[-1]
    else:
        num_subdomains = 0
        tld = ""

    max_label_len = max((len(lbl) for lbl in core_labels), default=0)
    has_long_domain_label = int(max_label_len >= 20)

    path_segments = [seg for seg in path.split("/") if seg]
    query_params = parse_qsl(query, keep_blank_values=True) if query else []

    url_len = len(raw_clean)
    num_digits = sum(1 for ch in raw_clean if ch.isdigit())
    num_letters = sum(1 for ch in raw_clean if ch.isalpha())
    num_vowels = sum(1 for ch in raw_clean.lower() if ch in "aeiou")
    num_special = sum(1 for ch in raw_clean if ch in SPECIAL_CHARS)
    consonant_runs = re.findall(r"[bcdfghjklmnpqrstvwxyz]+", f"{hostname}{path.lower()}")
    max_consonant_streak = max((len(run) for run in consonant_runs), default=0)
    has_shortener = int(hostname in URL_SHORTENERS)
    has_free_hosting = int(
        any(hostname == suf or hostname.endswith(suf) for suf in FREE_HOSTING_SUFFIXES)
    )

    core_digits = sum(1 for ch in core_host if ch.isdigit())
    domain_digit_ratio = round(core_digits / len(core_host), 6) if core_host else 0.0
    domain_num_hyphens = core_host.count("-")
    domain_num_dots = core_host.count(".")
    domain_char_entropy = _shannon_entropy(core_host)

    lowered = raw_clean.lower()
    pq_lower = f"{path} {query}".lower()
    pq_tokens = set(re.findall(r"[a-z0-9]+", pq_lower))

    # Hostnames often concatenate lure words (e.g. loginverify.com), whereas paths contain
    # words/slugs where naive substring matching creates false positives (e.g. 'securescan').
    domain_suspicious_kw_count = 0
    path_suspicious_kw_count = 0
    suspicious_kw_count = 0
    for kw in SUSPICIOUS_KEYWORDS:
        kw_compact = kw.replace("-", "")
        in_domain = kw in core_host or kw_compact in core_host
        in_path = kw in pq_tokens or kw_compact in pq_tokens
        if in_domain:
            domain_suspicious_kw_count += 1
        if in_path:
            path_suspicious_kw_count += 1
        if in_domain or in_path:
            suspicious_kw_count += 1

    # Check brand keywords inside host + path (excluding legitimate exact root domain match)
    reg_domain = extract_registrable_domain(raw_clean)
    reg_base = reg_domain.split(".")[0] if reg_domain else ""
    brand_kw_count = 0
    for brand in BRAND_KEYWORDS:
        if brand in lowered:
            # Count brand occurrence if it's in subdomain/path/query or combined with extra tokens
            if reg_base != brand or num_subdomains >= 1 and brand not in reg_base:
                brand_kw_count += 1
            elif brand in path.lower() or brand in query.lower():
                brand_kw_count += 1

    features: dict[str, float] = {
        "url_length": float(url_len),
        "domain_length": float(len(core_host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_dots": float(raw_clean.count(".")),
        "num_hyphens": float(raw_clean.count("-")),
        "num_digits": float(num_digits),
        "num_special_chars": float(num_special),
        "num_subdomains": float(num_subdomains),
        "num_query_params": float(len(query_params)),
        "num_path_segments": float(len(path_segments)),
        "has_ip_address": float(int(is_ip)),
        "has_userinfo": float(int(has_userinfo)),
        "has_percent_encoding": float(int(bool(PERCENT_ENCODING_PATTERN.search(raw_clean)))),
        "suspicious_keyword_count": float(suspicious_kw_count),
        "has_punycode": float(has_punycode),
        "is_https": float(int(scheme == "https")),
        "char_entropy": float(_shannon_entropy(raw_clean)),
        "digit_ratio": round(num_digits / url_len, 6) if url_len > 0 else 0.0,
        "has_long_domain_label": float(has_long_domain_label),
        "has_repeated_chars": float(int(bool(REPEATED_CHAR_PATTERN.search(raw_clean)))),
        "has_fragment": float(int(bool(fragment))),
        "brand_keyword_count": float(brand_kw_count),
        "has_risky_tld": float(int(tld in RISKY_TLDS)),
        "letter_ratio": round(num_letters / url_len, 6) if url_len > 0 else 0.0,
        "has_double_slash_in_path": float(int("//" in path)),
        "max_domain_label_length": float(max_label_len),
        "tld_length": float(len(tld)),
        "has_shortener_domain": float(has_shortener),
        "has_free_hosting_domain": float(has_free_hosting),
        "vowel_ratio": round(num_vowels / num_letters, 6) if num_letters > 0 else 0.0,
        "max_consonant_streak": float(max_consonant_streak),
        "domain_digit_ratio": float(domain_digit_ratio),
        "domain_num_hyphens": float(domain_num_hyphens),
        "domain_num_dots": float(domain_num_dots),
        "domain_char_entropy": float(domain_char_entropy),
        "domain_suspicious_keyword_count": float(domain_suspicious_kw_count),
        "path_suspicious_keyword_count": float(path_suspicious_kw_count),
    }
    return features


def features_to_vector(features: dict[str, float]) -> list[float]:
    """Convert extracted feature dict into an ordered numeric vector."""
    return [float(features[name]) for name in FEATURE_NAMES]


def detect_risk_indicators(features: dict[str, float], raw_url: str) -> list[RiskIndicator]:
    """Generate human-readable lexical risk indicators from extracted features.

    Individual features are treated as risk signals rather than definitive proof.
    HTTPS alone does not lower risk or imply legitimacy.
    """
    indicators: list[RiskIndicator] = []

    if features["has_ip_address"] > 0:
        indicators.append(
            RiskIndicator(
                code="IP_HOSTNAME",
                label="Literal IP address hostname",
                severity="high",
                detail=(
                    "Uses a raw IP address instead of a domain name, "
                    "common in ephemeral phishing hosts."
                ),
            )
        )
    if features["has_userinfo"] > 0:
        indicators.append(
            RiskIndicator(
                code="URL_USERINFO",
                label="Embedded userinfo (@) in URL",
                severity="high",
                detail=(
                    "Contains an '@' credential/userinfo section that can "
                    "obscure the true destination host."
                ),
            )
        )
    if features["has_punycode"] > 0:
        indicators.append(
            RiskIndicator(
                code="PUNYCODE_IDN",
                label="Punycode / IDN characters",
                severity="high",
                detail=(
                    "Uses internationalized or xn-- punycode labels which may "
                    "indicate homograph spoofing."
                ),
            )
        )
    if features["brand_keyword_count"] > 0:
        indicators.append(
            RiskIndicator(
                code="BRAND_IMPERSONATION_SIGNAL",
                label="Brand keyword outside primary domain",
                severity="high",
                detail="Known brand term appears in subdomain, path, or lookalike host structure.",
            )
        )
    if features["suspicious_keyword_count"] >= 2:
        indicators.append(
            RiskIndicator(
                code="SUSPICIOUS_KEYWORDS",
                label="Multiple credential/urgency keywords",
                severity="medium",
                detail=(
                    f"Detected {int(features['suspicious_keyword_count'])} "
                    "phishing-associated keywords in the URL."
                ),
            )
        )
    elif features["suspicious_keyword_count"] == 1:
        indicators.append(
            RiskIndicator(
                code="SUSPICIOUS_KEYWORD",
                label="Account/action keyword present",
                severity="low",
                detail=(
                    "Contains a sensitive action term (e.g., login, verify, account); "
                    "interpret in context."
                ),
            )
        )
    if features["num_subdomains"] >= 3:
        indicators.append(
            RiskIndicator(
                code="EXCESSIVE_SUBDOMAINS",
                label="Deep subdomain nesting",
                severity="medium",
                detail=(
                    f"Contains {int(features['num_subdomains'])} subdomains, "
                    "often used to mimic trusted domains."
                ),
            )
        )
    if features["url_length"] >= 100:
        indicators.append(
            RiskIndicator(
                code="LONG_URL",
                label="Unusually long URL",
                severity="medium",
                detail=(
                    f"URL length is {int(features['url_length'])} characters, "
                    "which can obscure destination details."
                ),
            )
        )
    if features["has_long_domain_label"] > 0:
        indicators.append(
            RiskIndicator(
                code="LONG_DOMAIN_LABEL",
                label="Long domain label",
                severity="medium",
                detail=(
                    f"Domain label reaches {int(features['max_domain_label_length'])} characters."
                ),
            )
        )
    if features["has_risky_tld"] > 0:
        indicators.append(
            RiskIndicator(
                code="HIGH_ABUSE_TLD",
                label="High-abuse TLD",
                severity="medium",
                detail=(
                    "Top-level domain frequently observed in short-lived or "
                    "low-cost phishing campaigns."
                ),
            )
        )
    if features["has_percent_encoding"] > 0:
        indicators.append(
            RiskIndicator(
                code="PERCENT_ENCODING",
                label="Percent-encoded characters",
                severity="low",
                detail="Contains %XX URL encoding, which can mask path or query characters.",
            )
        )
    if features["has_repeated_chars"] > 0:
        indicators.append(
            RiskIndicator(
                code="REPEATED_CHARACTERS",
                label="Repeated character sequence",
                severity="low",
                detail="Contains 4+ identical consecutive characters.",
            )
        )
    if features["digit_ratio"] >= 0.25:
        indicators.append(
            RiskIndicator(
                code="HIGH_DIGIT_RATIO",
                label="High numeric ratio",
                severity="medium",
                detail=f"{features['digit_ratio']:.0%} of URL characters are digits.",
            )
        )
    if features["char_entropy"] >= 4.5:
        indicators.append(
            RiskIndicator(
                code="HIGH_ENTROPY",
                label="High character entropy",
                severity="low",
                detail=(
                    f"Shannon entropy is {features['char_entropy']:.2f}, "
                    "indicating randomized strings or tokens."
                ),
            )
        )
    if features["has_double_slash_in_path"] > 0:
        indicators.append(
            RiskIndicator(
                code="DOUBLE_SLASH_PATH",
                label="Double slash in URL path",
                severity="medium",
                detail=(
                    "Contains '//' inside the path, sometimes used in "
                    "open-redirect obfuscation."
                ),
            )
        )
    if features["has_shortener_domain"] > 0:
        indicators.append(
            RiskIndicator(
                code="URL_SHORTENER",
                label="URL shortener domain",
                severity="medium",
                detail=(
                    "Uses a link-shortening service that obscures the true destination URL."
                ),
            )
        )
    if features["has_free_hosting_domain"] > 0:
        indicators.append(
            RiskIndicator(
                code="FREE_HOSTING_PLATFORM",
                label="User-hosted / free static platform",
                severity="medium",
                detail=(
                    "Hosted on a free/ephemeral publishing subdomain commonly abused "
                    "for credential-harvesting pages."
                ),
            )
        )
    if features["is_https"] == 0 and raw_url.strip():
        indicators.append(
            RiskIndicator(
                code="NO_HTTPS_SCHEME",
                label="Missing HTTPS scheme",
                severity="low",
                detail=(
                    "URL does not explicitly use HTTPS "
                    "(note: HTTPS presence alone never guarantees safety)."
                ),
            )
        )

    return indicators


def build_human_explanation(
    classification: str,
    risk_score: float,
    indicators: list[RiskIndicator],
    features: dict[str, float],
) -> str:
    """Create a clear, non-alarmist human-readable explanation for a scan result."""
    https_note = (
        " Although HTTPS is used, transport encryption does not guarantee site legitimacy."
        if features.get("is_https", 0) > 0
        else ""
    )
    if not indicators:
        return (
            f"Classified as {classification} (risk score {risk_score:.1f}/100) with no notable "
            f"lexical risk indicators detected.{https_note} This score is a machine learning "
            "estimate based solely on URL structure, not a guarantee of website safety."
        )

    top_labels = ", ".join(ind.label.lower() for ind in indicators[:3])
    return (
        f"Classified as {classification} (risk score {risk_score:.1f}/100). "
        f"Key structural signals observed: {top_labels}.{https_note} "
        "This score is a machine learning estimate based solely on URL syntax "
        "and not a guarantee of safety."
    )


def sanitize_url_for_storage(raw_url: str) -> str:
    """Redact userinfo, fragments, and query parameter values before saving scan history."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ""
    candidate, has_scheme = _safe_normalize_url(cleaned)
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return cleaned[:120]

    netloc = parsed.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{host_part}"

    redacted_query = ""
    if parsed.query:
        params = parse_qsl(parsed.query, keep_blank_values=True)
        if params:
            redacted_query = "&".join(f"{k}=[REDACTED]" for k, _ in params)
        else:
            redacted_query = "[REDACTED]"

    scheme_prefix = f"{parsed.scheme}://" if has_scheme and parsed.scheme else ""
    base = f"{scheme_prefix}{netloc}{parsed.path}"
    if redacted_query:
        base = f"{base}?{redacted_query}"
    if parsed.fragment:
        base = f"{base}#[REDACTED]"
    return base


def extract_features_batch(urls: list[str]) -> list[dict[str, float]]:
    """Extract features for a list of URLs."""
    return [extract_url_features(u) for u in urls]


def feature_names() -> list[str]:
    """Return ordered list of feature names."""
    return list(FEATURE_NAMES)


def features_dict_to_matrix(feature_dicts: list[dict[str, Any]]) -> list[list[float]]:
    """Convert a list of feature dicts into a 2D numeric matrix."""
    return [[float(row[name]) for name in FEATURE_NAMES] for row in feature_dicts]
