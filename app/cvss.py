"""CVSS 3.1 base score calculator.

Implements the official CVSS v3.1 base score formula from the FIRST.org
specification (https://www.first.org/cvss/v3.1/specification-document).
No network calls, no third-party CVSS library: this is a direct, auditable
implementation so every number can be checked by hand against the spec.
"""
from dataclasses import dataclass

# ---- metric weights (CVSS v3.1 spec, section 8.1) --------------------------

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_METRIC_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
_VALID = {
    "AV": set(_AV), "AC": set(_AC), "PR": set(_PR_UNCHANGED),
    "UI": set(_UI), "S": {"U", "C"}, "C": set(_CIA),
    "I": set(_CIA), "A": set(_CIA),
}
_SEVERITY_BANDS = [
    (0.0, 0.0, "None"), (0.1, 3.9, "Low"), (4.0, 6.9, "Medium"),
    (7.0, 8.9, "High"), (9.0, 10.0, "Critical"),
]


class InvalidVector(ValueError):
    pass


@dataclass(frozen=True)
class CvssResult:
    score: float
    severity: str
    vector: str


def _roundup(value: float) -> float:
    """CVSS 'Roundup' function (spec section 8.3): round up to 1 decimal place,
    done in integer cents to avoid binary floating-point error."""
    int_value = round(value * 100000)
    if int_value % 10000 == 0:
        return int_value / 100000
    return (int_value // 10000 + 1) / 10


def severity_for(score: float) -> str:
    for lo, hi, name in _SEVERITY_BANDS:
        if lo <= score <= hi:
            return name
    raise ValueError(f"score {score} out of range")


def parse_vector(vector: str) -> dict:
    """Parse a 'CVSS:3.1/AV:N/AC:L/...' string into a metric dict."""
    v = vector.strip()
    if v.upper().startswith("CVSS:3.1/"):
        v = v[len("CVSS:3.1/"):]
    elif v.upper().startswith("CVSS:3.0/"):
        v = v[len("CVSS:3.0/"):]
    parts = v.split("/")
    metrics: dict[str, str] = {}
    for part in parts:
        if not part:
            continue
        if ":" not in part:
            raise InvalidVector(f"'{part}' is not a METRIC:VALUE pair.")
        key, val = part.split(":", 1)
        key, val = key.strip().upper(), val.strip().upper()
        if key not in _VALID:
            raise InvalidVector(f"Unknown metric '{key}'.")
        if val not in _VALID[key]:
            raise InvalidVector(f"'{val}' is not a valid value for {key}.")
        metrics[key] = val
    missing = [m for m in _METRIC_ORDER if m not in metrics]
    if missing:
        raise InvalidVector(f"Missing required metric(s): {', '.join(missing)}.")
    return metrics


def build_vector(metrics: dict) -> str:
    return "CVSS:3.1/" + "/".join(f"{m}:{metrics[m]}" for m in _METRIC_ORDER)


def score_vector(vector: str) -> CvssResult:
    return score_metrics(parse_vector(vector))


def score_metrics(m: dict) -> CvssResult:
    """m must have keys AV, AC, PR, UI, S, C, I, A with valid CVSS 3.1 values."""
    for key in _METRIC_ORDER:
        if key not in m or m[key] not in _VALID[key]:
            raise InvalidVector(f"Missing or invalid value for metric {key}.")

    changed = m["S"] == "C"
    pr_table = _PR_CHANGED if changed else _PR_UNCHANGED

    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if not changed:
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr_table[m["PR"]] * _UI[m["UI"]]

    if impact <= 0:
        base_score = 0.0
    elif not changed:
        base_score = _roundup(min(impact + exploitability, 10))
    else:
        base_score = _roundup(min(1.08 * (impact + exploitability), 10))

    return CvssResult(score=round(base_score, 1), severity=severity_for(base_score),
                      vector=build_vector(m))
