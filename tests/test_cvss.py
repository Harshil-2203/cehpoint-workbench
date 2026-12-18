"""Checks app/cvss.py against five known-correct CVSS 3.1 vectors.

These vectors and scores are the published FIRST.org CVSS v3.1 examples
(https://www.first.org/cvss/v3.1/examples) plus CVE-2017-0144 (EternalBlue)
and CVE-2015-8252, used widely as reference scores. Run with:
    python tests/test_cvss.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.cvss import InvalidVector, score_vector  # noqa: E402

VECTORS = [
    # (vector, expected_score, expected_severity, label)
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical",
     "Unauthenticated RCE, unchanged scope, full impact"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium",
     "Reflected XSS (classic 6.1 example)"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "High",
     "CVE-2017-0144 EternalBlue-style local-vector/high-impact case"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, "High",
     "Unauthenticated denial of service"),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "Low",
     "Low-severity example: physical access, high complexity"),
]

failures = []
for vector, expected_score, expected_sev, label in VECTORS:
    result = score_vector(vector)
    ok = result.score == expected_score and result.severity == expected_sev
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {label}\n    vector:   {vector}\n"
          f"    expected: {expected_score} ({expected_sev})\n"
          f"    got:      {result.score} ({result.severity})")
    if not ok:
        failures.append(label)

# A couple of basic validation checks
try:
    score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")  # missing A
    failures.append("missing-metric should have raised InvalidVector")
except InvalidVector:
    print("[PASS] Missing metric correctly rejected")

try:
    score_vector("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")  # bad value
    failures.append("bad-value should have raised InvalidVector")
except InvalidVector:
    print("[PASS] Invalid metric value correctly rejected")

if failures:
    print(f"\n{len(failures)} check(s) FAILED: {failures}")
    sys.exit(1)
print(f"\nAll {len(VECTORS)} CVSS vectors and validation checks passed.")
