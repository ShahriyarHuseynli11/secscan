"""CWE -> OWASP Top 10 (2021) mapping and OWASP label normalisation."""
from __future__ import annotations

import re
from typing import Iterable

OWASP_2021 = {
    "A01": "A01:2021 - Broken Access Control",
    "A02": "A02:2021 - Cryptographic Failures",
    "A03": "A03:2021 - Injection",
    "A04": "A04:2021 - Insecure Design",
    "A05": "A05:2021 - Security Misconfiguration",
    "A06": "A06:2021 - Vulnerable and Outdated Components",
    "A07": "A07:2021 - Identification and Authentication Failures",
    "A08": "A08:2021 - Software and Data Integrity Failures",
    "A09": "A09:2021 - Security Logging and Monitoring Failures",
    "A10": "A10:2021 - Server-Side Request Forgery",
}

# Official OWASP 2021 CWE lists (condensed to the CWEs commonly emitted by SAST tools).
_CATEGORY_CWES: dict[str, tuple[int, ...]] = {
    "A01": (22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425,
            441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275),
    "A02": (261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335,
            336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916),
    "A03": (20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99,
            100, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917),
    "A04": (73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430,
            434, 444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656,
            657, 799, 807, 840, 841, 927, 1021, 1173),
    "A05": (2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942,
            1004, 1032, 1174),
    "A06": (937, 1035, 1104),
    "A07": (255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521,
            613, 620, 640, 798, 940, 1216),
    "A08": (345, 353, 426, 494, 502, 565, 784, 829, 830, 915),
    "A09": (117, 223, 532, 778),
    "A10": (918,),
}

CWE_TO_OWASP: dict[int, str] = {
    cwe: OWASP_2021[cat] for cat, cwes in _CATEGORY_CWES.items() for cwe in cwes
}

# OWASP 2017 -> 2021 (for rules that only carry 2017 tags).
_2017_TO_2021 = {
    "A01": "A03", "A02": "A07", "A03": "A02", "A04": "A05", "A05": "A01",
    "A06": "A05", "A07": "A03", "A08": "A08", "A09": "A06", "A10": "A09",
}

_OWASP_RE = re.compile(r"A\s*0?(\d{1,2})\s*[:\-]\s*(20\d{2})", re.IGNORECASE)


def owasp_for_cwe(cwe: str | None) -> str | None:
    """'CWE-89' -> 'A03:2021 - Injection' (None when the CWE is not in the Top 10 mapping)."""
    if not cwe:
        return None
    m = re.search(r"(\d+)", cwe)
    return CWE_TO_OWASP.get(int(m.group(1))) if m else None


def normalize_owasp(tags: str | Iterable[str] | None) -> str | None:
    """Pick the best OWASP Top 10 label from rule metadata, always expressed as 2021."""
    if tags is None:
        return None
    items = [tags] if isinstance(tags, str) else list(tags)
    converted: str | None = None
    for item in items:
        m = _OWASP_RE.search(str(item))
        if not m:
            continue
        num, year = f"A{int(m.group(1)):02d}", m.group(2)
        if year == "2021" and num in OWASP_2021:
            return OWASP_2021[num]
        if year == "2017" and converted is None and num in _2017_TO_2021:
            converted = OWASP_2021[_2017_TO_2021[num]]
    return converted


def resolve_owasp(cwe: str | None, tags: str | Iterable[str] | None = None) -> str | None:
    """Prefer explicit rule metadata; fall back to the CWE mapping."""
    return normalize_owasp(tags) or owasp_for_cwe(cwe)
