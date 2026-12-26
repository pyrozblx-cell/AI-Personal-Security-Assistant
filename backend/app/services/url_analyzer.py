import ipaddress
import re
import unicodedata
from urllib.parse import urlparse

import tldextract

from app.services.findings import Finding

# Strictly offline PSL extraction using the snapshot bundled with tldextract.
_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    fallback_to_snapshot=True,
)

DANGEROUS_SCHEMES = frozenset({"javascript", "vbscript", "data", "file", "blob", "about"})
KNOWN_NON_HTTP_SCHEMES = frozenset(
    {"ftp", "ftps", "sftp", "smb", "ws", "wss", "jar", "gopher", "ldap", "ldaps", "mailto", "tel", "sms"}
)
ALLOWED_HTTP_PORTS = frozenset({80, 443, 8080, 8443})

URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "is.gd",
        "ow.ly",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "tiny.cc",
    }
)

HIGH_ABUSE_TLDS = frozenset({"zip", "mov", "tk", "ml", "ga", "cf", "gq"})

# Legitimate public suffixes per brand. Domains matching these exact (brand, suffix)
# pairs are treated as official; lookalikes or brand tokens placed in other domains
# or subdomains are flagged.
BRAND_LEGITIMATE_SUFFIXES: dict[str, frozenset[str]] = {
    "paypal": frozenset({"com", "co.uk", "de", "fr", "it", "es", "ca", "com.au", "co.in", "me"}),
    "google": frozenset(
        {
            "com", "co.uk", "de", "fr", "it", "es", "ca", "com.au", "co.in", "co.jp",
            "nl", "pl", "com.br", "com.mx", "ch", "se", "no", "fi", "dk", "be", "at",
        }
    ),
    "microsoft": frozenset({"com", "net", "co.uk", "de", "fr", "ca", "com.au", "co.in"}),
    "amazon": frozenset(
        {"com", "co.uk", "de", "fr", "it", "es", "ca", "com.au", "in", "co.jp", "nl", "com.br", "com.mx"}
    ),
    "apple": frozenset({"com", "co.uk", "de", "fr", "it", "es", "ca", "com.au", "co.in", "co.jp"}),
    "facebook": frozenset({"com", "net", "co.uk", "de", "fr"}),
    "netflix": frozenset({"com", "co.uk", "de", "fr", "ca", "com.au"}),
    "chase": frozenset({"com"}),
    "wellsfargo": frozenset({"com"}),
    "citibank": frozenset({"com", "co.uk", "co.in"}),
    "bankofamerica": frozenset({"com"}),
}

# Short/dictionary words require stronger context (token separator, subdomain placement,
# or security lure) before flagging to avoid false positives like pineapple.com.
DICTIONARY_BRANDS = frozenset({"apple", "chase"})
BRAND_LURE_TERMS = frozenset(
    {"login", "signin", "verify", "secure", "account", "support", "update", "billing", "id", "auth", "wallet", "pay"}
)

# Common Cyrillic/Greek/Armenian visual confusables mapped to ASCII Latin equivalents.
CONFUSABLE_MAP = str.maketrans(
    {
        # Cyrillic lowercase & uppercase
        "\u0430": "a", "\u0410": "a",  # а А
        "\u0435": "e", "\u0415": "e",  # е Е
        "\u043e": "o", "\u041e": "o",  # о О
        "\u0440": "p", "\u0420": "p",  # р Р
        "\u0441": "c", "\u0421": "c",  # с С
        "\u0443": "y", "\u0423": "y",  # у У
        "\u0445": "x", "\u0425": "x",  # х Х
        "\u0456": "i", "\u0406": "i",  # і І
        "\u0458": "j", "\u0408": "j",  # ј Ј
        "\u0455": "s", "\u0405": "s",  # ѕ Ѕ
        "\u04cf": "l", "\u04c0": "l",  # ӏ Ӏ
        "\u043a": "k", "\u041a": "k",  # к К
        "\u043c": "m", "\u041c": "m",  # м М
        "\u043d": "h", "\u041d": "h",  # н Н
        "\u0442": "t", "\u0422": "t",  # т Т
        "\u0432": "b", "\u0412": "b",  # в В
        # Greek
        "\u03b1": "a", "\u0391": "a",  # α Α
        "\u03b5": "e", "\u0395": "e",  # ε Ε
        "\u03bf": "o", "\u039f": "o",  # ο Ο
        "\u03c1": "p", "\u03a1": "p",  # ρ Ρ
        "\u03bd": "v",                 # ν
        "\u03c4": "t", "\u03a4": "t",  # τ Τ
        "\u03ba": "k", "\u039a": "k",  # κ Κ
        "\u03bc": "m", "\u039c": "m",  # μ Μ
        "\u03b9": "i", "\u0399": "i",  # ι Ι
        "\u03c7": "x", "\u03a7": "x",  # χ Χ
        "\u03b7": "n", "\u0397": "h",  # η Η
        "\u03c5": "u", "\u03a5": "y",  # υ Υ
    }
)

_HIGH_RISK_MIXED_SCRIPTS = frozenset({"CYRILLIC", "GREEK", "ARMENIAN"})
_ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_HOST_PORT_RE = re.compile(r"^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):\d+(?:[/?#]|$)")
_INT_OR_HEX_IP_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d{7,10})$")
_OCTAL_OR_SHORT_IP_RE = re.compile(r"^(?:(?:0[0-7]+|0x[0-9a-fA-F]+|\d+)\.){1,3}(?:0[0-7]+|0x[0-9a-fA-F]+|\d+)$")


def _extract_scripts(text: str) -> set[str]:
    scripts: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if name:
            scripts.add(name.split()[0])
    return scripts


def _confusable_skeleton(text: str) -> str:
    return text.lower().translate(CONFUSABLE_MAP)


def _ascii_leet_skeleton(text: str) -> str:
    normalized = text.lower()
    normalized = normalized.replace("rn", "m").replace("vv", "w")
    return normalized.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"}))


def _check_scheme(raw: str) -> tuple[str | None, list[Finding]]:
    """Inspect URL scheme before parsing.

    Returns ``(normalized_candidate_or_None, findings)``. If ``normalized_candidate`` is
    ``None``, analysis should stop and return those findings immediately.
    """
    # Strip ASCII tabs/newlines only for scheme sniffing so "java\tscript:..." is caught.
    compact = re.sub(r"[\x00-\x20]+", "", raw).lower()
    scheme_match = _SCHEME_PREFIX_RE.match(compact)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme in DANGEROUS_SCHEMES:
            return None, [
                Finding(
                    code="dangerous_scheme",
                    weight=80,
                    message=(
                        f"The URL uses a dangerous or executable scheme ({scheme}:). "
                        "Do not open or run it."
                    ),
                )
            ]

    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None, [
            Finding(
                code="malformed_url",
                weight=30,
                message=(
                    "The input does not appear to be a valid URL because it contains "
                    "whitespace or control characters."
                ),
            )
        ]

    if "://" in raw:
        match = _SCHEME_PREFIX_RE.match(raw)
        if match:
            scheme = match.group(1).lower()
            if scheme not in {"http", "https"}:
                return None, [
                    Finding(
                        code="unsupported_scheme",
                        weight=45,
                        message=(
                            f"The URL uses an unsupported or uncommon scheme ({scheme}://). "
                            "Verify it carefully before interacting."
                        ),
                    )
                ]
            return raw, []
        return None, [
            Finding(
                code="malformed_url",
                weight=30,
                message="The input is not a valid URL format (malformed scheme).",
            )
        ]

    match = _SCHEME_PREFIX_RE.match(raw)
    if match:
        scheme = match.group(1).lower()
        if scheme in {"http", "https"}:
            return None, [
                Finding(
                    code="malformed_url",
                    weight=30,
                    message=f"The URL has a malformed {scheme}: scheme (missing '//').",
                )
            ]
        if scheme in KNOWN_NON_HTTP_SCHEMES:
            weight = 20 if scheme in {"mailto", "tel", "sms"} else 45
            return None, [
                Finding(
                    code="unsupported_scheme",
                    weight=weight,
                    message=f"The input uses a non-web scheme ({scheme}:), not an HTTP/HTTPS website link.",
                )
            ]
        if _HOST_PORT_RE.match(raw):
            return "http://" + raw, []

    return "http://" + raw, []


def _parse_ip(host: str) -> tuple[bool, bool, str]:
    """Return ``(is_ip, is_obfuscated, description)`` for a normalized hostname."""
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        family = "IPv6" if ip_obj.version == 6 else "IPv4"
        scope = "loopback/private " if (ip_obj.is_private or ip_obj.is_loopback) else ""
        return True, False, f"The URL uses a literal {scope}{family} address ({ip_obj}) instead of a domain name."

    # Catch obfuscated numeric/hex/octal IPv4 forms like http://2130706433 or http://0x7f000001.
    if _INT_OR_HEX_IP_RE.match(host):
        return (
            True,
            True,
            "The URL appears to use an obfuscated integer or hexadecimal IP address instead of a domain name.",
        )
    if _OCTAL_OR_SHORT_IP_RE.match(host):
        return (
            True,
            True,
            "The URL appears to use a non-standard (octal, hex, or shorthand) IPv4 address format.",
        )
    return False, False, ""


def _split_domain(host: str) -> tuple[str, str, str, str]:
    """Return ``(subdomain, domain, suffix, registered_domain)`` using offline PSL."""
    extracted = _EXTRACTOR(host)
    if extracted.suffix:
        registered = extracted.top_domain_under_public_suffix or f"{extracted.domain}.{extracted.suffix}"
        return extracted.subdomain, extracted.domain, extracted.suffix, registered

    # Fallback for reserved/non-PSL suffixes such as `.example` or `.local`.
    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) >= 2:
        suffix = labels[-1]
        domain = labels[-2]
        subdomain = ".".join(labels[:-2])
        return subdomain, domain, suffix, f"{domain}.{suffix}"
    if len(labels) == 1:
        return "", labels[0], "", labels[0]
    return "", "", "", ""


def _decode_and_check_idn(host: str) -> tuple[str, list[Finding]]:
    """Decode punycode and inspect Unicode scripts for homograph attacks.

    Returns ``(unicode_host, findings)``.
    """
    findings: list[Finding] = []
    has_punycode = False
    has_non_ascii = False
    decoded_labels: list[str] = []
    mixed_script = False
    confusable_scripts: set[str] = set()

    for label in host.split("."):
        decoded_label = label
        if label.startswith("xn--"):
            has_punycode = True
            try:
                decoded_label = label.encode("ascii").decode("idna")
            except UnicodeError:
                findings.append(
                    Finding(
                        code="malformed_url",
                        weight=30,
                        message="The hostname contains an invalid punycode (IDN) label.",
                    )
                )
        elif any(ord(ch) > 127 for ch in label):
            has_non_ascii = True
            try:
                # Confirm the raw Unicode label can be converted to IDNA ASCII safely.
                label.encode("idna")
            except UnicodeError:
                findings.append(
                    Finding(
                        code="malformed_url",
                        weight=30,
                        message="The hostname contains invalid internationalized domain characters.",
                    )
                )

        scripts = _extract_scripts(decoded_label)
        if "LATIN" in scripts and (scripts & _HIGH_RISK_MIXED_SCRIPTS):
            mixed_script = True
        confusable_scripts.update(scripts & _HIGH_RISK_MIXED_SCRIPTS)
        decoded_labels.append(decoded_label)

    unicode_host = ".".join(decoded_labels)

    if has_punycode:
        findings.append(
            Finding(
                code="punycode_host",
                weight=30,
                message=(
                    f"The hostname uses punycode/internationalized encoding "
                    f"(decoded: {unicode_host})."
                ),
            )
        )
    elif has_non_ascii:
        findings.append(
            Finding(
                code="non_ascii_host",
                weight=22,
                message="The hostname contains non-ASCII Unicode characters; inspect it carefully for lookalikes.",
            )
        )

    if mixed_script:
        findings.append(
            Finding(
                code="unicode_homograph",
                weight=65,
                message=(
                    "The hostname mixes Latin and non-Latin scripts in a single label "
                    f"(decoded: {unicode_host}), a strong sign of a Unicode homograph attack."
                ),
            )
        )
    elif confusable_scripts:
        # Pure non-Latin label whose skeleton matches a known ASCII brand (e.g. Cyrillic аррӏе.com).
        _, domain, _, _ = _split_domain(unicode_host)
        skeleton = _confusable_skeleton(domain)
        if skeleton in BRAND_LEGITIMATE_SUFFIXES:
            findings.append(
                Finding(
                    code="unicode_homograph",
                    weight=65,
                    message=(
                        f"The hostname uses visually confusable characters resembling '{skeleton}' "
                        f"(decoded: {unicode_host})."
                    ),
                )
            )

    return unicode_host, findings


def _check_brand_impersonation(
    subdomain: str,
    domain: str,
    suffix: str,
    unicode_domain: str,
    unicode_subdomain: str,
) -> Finding | None:
    """Detect brand spoofing using PSL-parsed registered domains and confusable skeletons."""
    lower_domain = domain.lower()
    lower_sub = subdomain.lower()
    lower_suffix = suffix.lower()
    domain_tokens = set(re.split(r"[^a-z0-9]+", lower_domain))
    sub_tokens = set(re.split(r"[^a-z0-9]+", lower_sub)) if lower_sub else set()
    all_tokens = domain_tokens | sub_tokens

    confusable_dom = _confusable_skeleton(unicode_domain)
    confusable_sub = _confusable_skeleton(unicode_subdomain)
    leet_dom = _ascii_leet_skeleton(lower_domain)
    leet_dom_tokens = {_ascii_leet_skeleton(tok) for tok in domain_tokens if tok}
    leet_sub_tokens = {_ascii_leet_skeleton(tok) for tok in sub_tokens if tok}

    # First check whether the registered domain itself is an official brand domain
    # (prevents cross-brand false positives like paypal.microsoft.com).
    legit_suffixes_for_domain = BRAND_LEGITIMATE_SUFFIXES.get(lower_domain)
    if legit_suffixes_for_domain is not None and lower_suffix in legit_suffixes_for_domain:
        return None

    for brand in BRAND_LEGITIMATE_SUFFIXES:
        # Confusable / homograph match on the domain label itself (e.g. pаypal.com, аррӏе.com).
        if confusable_dom == brand and lower_domain != brand:
            return Finding(
                code="brand_impersonation",
                weight=55,
                message=(
                    f"The domain visually mimics '{brand}' using lookalike characters. "
                    "Verify the exact registered domain."
                ),
            )

        # ASCII leet-speak spoof on the domain label or hyphenated token
        # (e.g. paypa1.com, g00gle.com, g00gle-verify.example, rnicrosoft-support.example).
        if (leet_dom == brand and lower_domain != brand) or (
            brand in leet_dom_tokens and brand not in domain_tokens
        ):
            return Finding(
                code="brand_impersonation",
                weight=55,
                message=(
                    f"The domain '{domain}.{suffix}' closely mimics '{brand}' using character "
                    "substitutions (lookalike domain)."
                ),
            )

        # Leet-speak spoof placed in a subdomain token (e.g. paypa1.login.example).
        if brand in leet_sub_tokens and brand not in sub_tokens:
            return Finding(
                code="brand_impersonation",
                weight=55,
                message=(
                    f"The URL places a lookalike of '{brand}' in a subdomain of an unrelated domain "
                    f"('{domain}.{suffix}')."
                ),
            )

        # Brand placed inside the subdomain of a different registered domain (e.g. paypal.com.evil.example).
        if brand in sub_tokens or (brand not in DICTIONARY_BRANDS and brand in confusable_sub):
            return Finding(
                code="brand_impersonation",
                weight=55,
                message=(
                    f"The URL places the brand name '{brand}' in a subdomain of an unrelated domain "
                    f"('{domain}.{suffix}')."
                ),
            )

        # Brand embedded inside a different registered domain label (e.g. evilpaypal.com, paypal-login.com).
        if brand in DICTIONARY_BRANDS:
            # Guard against false positives like pineapple.com or applepie.org.
            if brand in domain_tokens or (
                brand in lower_domain and any(lure in all_tokens or lure in lower_domain for lure in BRAND_LURE_TERMS)
            ):
                return Finding(
                    code="brand_impersonation",
                    weight=55,
                    message=(
                        f"The registered domain '{domain}.{suffix}' references '{brand}' "
                        "but is not an official domain for that brand."
                    ),
                )
        elif brand in lower_domain and lower_domain != brand:
            return Finding(
                code="brand_impersonation",
                weight=55,
                message=(
                    f"The registered domain '{domain}.{suffix}' contains '{brand}' "
                    "but does not match the brand's official domain."
                ),
            )

    return None


def _check_userinfo(netloc: str) -> list[Finding]:
    """Detect suspicious userinfo (`user@host`) sections in the authority."""
    if "@" not in netloc:
        return []
    userinfo = netloc.rsplit("@", 1)[0].lower()
    findings = [
        Finding(
            code="userinfo_in_url",
            weight=45,
            message=(
                "The URL contains an '@' user-information section before the hostname. "
                "Attackers use this to disguise the true destination domain."
            ),
        )
    ]
    if "." in userinfo or any(brand in userinfo for brand in BRAND_LEGITIMATE_SUFFIXES):
        findings.append(
            Finding(
                code="deceptive_userinfo",
                weight=25,
                message=(
                    "The text before '@' resembles a domain or brand name, "
                    "which strongly indicates link deception."
                ),
            )
        )
    return findings


def _is_valid_ascii_hostname(host: str) -> bool:
    if not host or len(host) > 253 or ".." in host:
        return False
    labels = host.split(".")
    return all(_ASCII_LABEL_RE.match(label) for label in labels)


def analyze_url(value: str) -> list[Finding]:
    """Analyze a URL string offline and return structured, deduplicatable findings."""
    raw = value.strip()
    if not raw:
        return [
            Finding(
                code="missing_host",
                weight=30,
                message="The input does not appear to contain a valid hostname.",
            )
        ]

    candidate, scheme_findings = _check_scheme(raw)
    if candidate is None:
        return scheme_findings

    try:
        parsed = urlparse(candidate)
        raw_host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return [
            Finding(
                code="malformed_url",
                weight=30,
                message="The input is not a valid URL format (malformed authority, port, or IPv6 address).",
            )
        ]

    host = raw_host.rstrip(".")
    if not host:
        return [
            Finding(
                code="missing_host",
                weight=30,
                message="The input does not appear to contain a valid hostname.",
            )
        ]

    findings: list[Finding] = []

    if parsed.scheme != "https":
        findings.append(
            Finding(
                code="non_https",
                weight=22,
                message="The URL does not use HTTPS.",
            )
        )

    findings.extend(_check_userinfo(parsed.netloc))

    if port is not None and port not in ALLOWED_HTTP_PORTS:
        findings.append(
            Finding(
                code="unusual_port",
                weight=15,
                message=f"The URL uses an uncommon port (:{port}).",
            )
        )

    is_ip, is_obfuscated_ip, ip_message = _parse_ip(host)
    if is_ip:
        findings.append(
            Finding(
                code="ip_address_host",
                weight=45 if is_obfuscated_ip else 35,
                message=ip_message,
            )
        )
        return findings

    unicode_host, idn_findings = _decode_and_check_idn(host)
    findings.extend(idn_findings)

    # Validate label structure for pure-ASCII hosts without invalid punycode.
    if all(ord(ch) < 128 for ch in host) and not _is_valid_ascii_hostname(host):
        findings.append(
            Finding(
                code="malformed_url",
                weight=30,
                message="The hostname contains invalid syntax or empty labels.",
            )
        )

    subdomain, domain, suffix, registered = _split_domain(host)
    u_subdomain, u_domain, _, _ = _split_domain(unicode_host)

    # Subdomain-aware URL shortener detection (e.g. bit.ly, www.bit.ly, go.bit.ly).
    if registered in URL_SHORTENERS:
        findings.append(
            Finding(
                code="url_shortener",
                weight=28,
                message=(
                    f"The URL uses a known link-shortening domain ({registered}), "
                    "which hides the final destination."
                ),
            )
        )

    # Brand impersonation detection via PSL + confusable skeletons.
    brand_finding = _check_brand_impersonation(subdomain, domain, suffix, u_domain, u_subdomain)
    if brand_finding is not None:
        findings.append(brand_finding)

    if len(host) > 45:
        findings.append(
            Finding(
                code="long_hostname",
                weight=15,
                message="The hostname is unusually long.",
            )
        )

    sub_labels = [lbl for lbl in subdomain.split(".") if lbl]
    if len(sub_labels) >= 3:
        findings.append(
            Finding(
                code="many_subdomains",
                weight=18,
                message="The hostname has many subdomains, which is sometimes used to disguise phishing links.",
            )
        )

    if suffix.lower() in HIGH_ABUSE_TLDS:
        findings.append(
            Finding(
                code="suspicious_tld",
                weight=15,
                message=f"The URL uses a top-level domain (.{suffix}) commonly abused in phishing campaigns.",
            )
        )

    return findings
