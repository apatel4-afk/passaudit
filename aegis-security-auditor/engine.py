import math
import re
import secrets
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List

WORDLIST = (
    "amber", "anchor", "atlas", "beacon", "breeze", "canyon", "cedar", "cipher",
    "cobalt", "compass", "coral", "crest", "delta", "ember", "falcon", "fjord",
    "fossil", "glacier", "granite", "harbor", "horizon", "indigo", "jasper", "kestrel",
    "lantern", "lumen", "marble", "meadow", "meteor", "nebula", "nectar", "nimbus",
    "obsidian", "olive", "onyx", "orchid", "osprey", "pebble", "photon", "pine",
    "pixel", "planet", "prism", "quartz", "raven", "ripple", "saffron", "sequoia",
    "shadow", "signal", "silver", "solar", "spruce", "summit", "timber", "topaz",
    "velvet", "vertex", "voyager", "willow", "zenith", "zephyr",
)

COMMON_SEQ_RE = re.compile(
    r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwerty|asdf|zxcv|"
    r"password|admin|welcome|letmein|iloveyou|dragon|monkey)",
    re.IGNORECASE,
)
REPEAT_RE = re.compile(r"(.)\1{2,}")
YEAR_SUFFIX_RE = re.compile(r"(19\d\d|20[0-3]\d)$")
WORD_SHAPE_RE = re.compile(r"^[A-Z][a-z]+[!@#$%^&*0-9]{1,4}$")


def calculate_shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def format_duration(seconds: float) -> str:
    if not math.isfinite(seconds) or seconds <= 0.001:
        return "Instant (< 1 ms)"
    if seconds < 1:
        return f"{round(seconds * 1000)} ms"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 3600:
        return f"{round(seconds / 60)} minutes"
    if seconds < 86400:
        return f"{round(seconds / 3600)} hours"
    if seconds < 3.1536e7:
        return f"{round(seconds / 86400)} days"
    years = seconds / 3.1536e7
    if years < 1000:
        return f"{years:.1f} years"
    if years < 1e6:
        return f"{round(years):,} years"
    if years < 1e9:
        return f"{years / 1e6:.1f}M years"
    if years < 1e12:
        return f"{years / 1e9:.1f}B years"
    return "Trillions+ years"


def audit_password(secret: str) -> Dict[str, Any]:
    s = "" if secret is None else str(secret)
    length = len(s)
    has_lower = bool(re.search(r"[a-z]", s))
    has_upper = bool(re.search(r"[A-Z]", s))
    has_digit = bool(re.search(r"\d", s))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", s))

    charset_size = 0
    if has_lower:
        charset_size += 26
    if has_upper:
        charset_size += 26
    if has_digit:
        charset_size += 10
    if has_symbol:
        charset_size += 33

    pool_bits = length * math.log2(charset_size) if (length > 0 and charset_size > 0) else 0.0
    shannon_per_char = calculate_shannon_entropy(s)
    shannon_total = shannon_per_char * length

    findings: List[Dict[str, str]] = []
    penalty_bits = 0

    if length == 0:
        findings.append({
            "id": "PWD-000",
            "title": "Empty Input",
            "severity": "critical",
            "description": "Enter a password or secret key to measure its strength.",
            "fix": "Use at least 14-16 random characters or a 4+ word passphrase.",
        })
    elif length < 8:
        findings.append({
            "id": "PWD-001",
            "title": "Critically Short Length (< 8 characters)",
            "severity": "critical",
            "description": f"At {length} characters, modern GPU cracking rigs can exhaust the entire search space rapidly.",
            "fix": "Increase length to at least 14 characters (or 32+ characters for API keys).",
        })
        penalty_bits += 22
    elif length < 12:
        findings.append({
            "id": "PWD-002",
            "title": "Short Length (< 12 characters)",
            "severity": "high",
            "description": f"Length is {length} characters. Passwords under 12 characters lack sufficient brute-force margin.",
            "fix": "Aim for 14-20+ characters so length alone multiplies crack resistance.",
        })
        penalty_bits += 14

    active_classes = sum((has_lower, has_upper, has_digit, has_symbol))
    if length > 0 and active_classes <= 1:
        findings.append({
            "id": "PWD-003",
            "title": "Single Character Type Only",
            "severity": "high",
            "description": "Using only one character set shrinks the attacker search pool.",
            "fix": "Mix uppercase, lowercase, digits, and symbols, or use a longer random passphrase.",
        })
        penalty_bits += 14

    if REPEAT_RE.search(s):
        findings.append({
            "id": "PWD-004",
            "title": "Repeated Consecutive Characters",
            "severity": "medium",
            "description": 'Sequences like "aaa" or "111" reduce true randomness and are prioritized by cracking rules.',
            "fix": "Replace repeated characters with unpredictable random characters.",
        })
        penalty_bits += 14

    if COMMON_SEQ_RE.search(s):
        findings.append({
            "id": "PWD-005",
            "title": "Common Word or Keyboard Sequence Detected",
            "severity": "critical",
            "description": 'Dictionary words and keyboard walks ("1234", "qwerty", "password") are tested first in wordlist attacks.',
            "fix": "Never use dictionary words or keyboard rows; generate random characters or unrelated words.",
        })
        penalty_bits += 34

    if YEAR_SUFFIX_RE.search(s):
        findings.append({
            "id": "PWD-006",
            "title": "Predictable Trailing Year Pattern",
            "severity": "medium",
            "description": "Appending a 4-digit year (e.g., 2025) is one of the most common mask patterns in password cracking tools.",
            "fix": "Avoid appending years or dates to base words.",
        })
        penalty_bits += 12

    if WORD_SHAPE_RE.match(s) and length < 16:
        findings.append({
            "id": "PWD-007",
            "title": "Predictable Capitalized-Word + Suffix Shape",
            "severity": "low",
            "description": 'Attackers use mask attacks (?u?l?l...?d?s) specifically targeting "Word + symbol/digits" habits.',
            "fix": "Break up predictable structure by mixing symbols/numbers throughout or using 4+ random words.",
        })
        penalty_bits += 8

    effective_bits = (
        0
        if length == 0
        else max(0, round(min(pool_bits, shannon_total * 1.15 + 10) - penalty_bits))
    )

    # Offline GPU rig (~10B guesses/s) vs rate-limited login (~100/s)
    key_space_half = math.pow(2, min(effective_bits - 1, 128)) if effective_bits > 0 else 0.0
    offline_crack = format_duration(key_space_half / 1e10)
    online_crack = format_duration(key_space_half / 100.0)

    score = 0 if length == 0 else min(100, round((effective_bits / 105.0) * 100))

    grade = "F"
    rating = "Critical"
    if score >= 92:
        grade = "A+"
        rating = "Cryptographic"
    elif score >= 80:
        grade = "A"
        rating = "Very Strong"
    elif score >= 65:
        grade = "B"
        rating = "Strong"
    elif score >= 45:
        grade = "C"
        rating = "Moderate"
    elif score >= 25:
        grade = "D"
        rating = "Weak"

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1

    total_checks = 7
    passed_checks = max(0, total_checks - len(findings))

    radar = {
        "lengthScore": min(100, round((length / 18.0) * 100)),
        "unpredictability": min(100, round((shannon_per_char / 4.5) * 100)),
        "diversity": round((active_classes / 4.0) * 100),
        "patternSafety": max(10, round(100 - penalty_bits * 1.8)),
        "crackResistance": score,
    }

    return {
        "mode": "password",
        "target": f"{length}-char secret" if length > 0 else "empty input",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
        "metrics": {
            "length": length,
            "charsetSize": charset_size,
            "hasLower": has_lower,
            "hasUpper": has_upper,
            "hasDigit": has_digit,
            "hasSymbol": has_symbol,
            "shannonPerChar": f"{shannon_per_char:.2f}",
            "poolEntropyBits": round(pool_bits),
            "effectiveBits": effective_bits,
            "offlineCrackTime": offline_crack,
            "onlineCrackTime": online_crack,
            "rating": rating,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "posture": rating,
            "counts": counts,
            "passedChecks": passed_checks,
            "totalChecksCount": total_checks,
            "radar": radar,
        },
    }


def generate_secure_secret(length: int, mode: str) -> str:
    target_len = max(12, min(64, int(length)))
    if mode == "passphrase":
        word_count = max(4, min(7, round(target_len / 6.0)))
        picked = [secrets.choice(WORDLIST) for _ in range(word_count)]
        suffix = secrets.randbelow(90) + 10
        return f"{'-'.join(picked)}-{suffix}"

    if mode == "hex":
        return secrets.token_hex((target_len + 1) // 2)[:target_len]

    alphabet = (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        if mode == "alphanum"
        else "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*_-+="
    )
    return "".join(secrets.choice(alphabet) for _ in range(target_len))
