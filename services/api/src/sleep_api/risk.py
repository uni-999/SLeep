"""Priority of a CVE finding (docs/cve-minimum.md, 6.5).

A deterministic rule, not a model (invariant 5): the same inputs always give
the same score and the same reasons, and every factor is named in the reasons.

    impact       I = cvss_score / 10;
                     without CVSS, by severity: critical 0.95, high 0.8,
                     medium 0.55, low 0.25, info 0, unknown 0.5
    likelihood   L = 1.0 if the CVE is in CISA KEV;
                     otherwise the EPSS percentile; without EPSS 0.5
    priority       = round(100 × I × L), halves rounded up

This ranks findings; it is not an expected loss: an EPSS percentile is not a
probability. The device's risk is the highest priority among its active
findings and is computed on read (invariant 7).
"""

from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal


SEVERITY_IMPACT: dict[str, Decimal] = {
    "critical": Decimal("0.95"),
    "high": Decimal("0.8"),
    "medium": Decimal("0.55"),
    "low": Decimal("0.25"),
    "info": Decimal("0"),
    "unknown": Decimal("0.5"),
}
UNKNOWN_LIKELIHOOD = Decimal("0.5")
KEV_LIKELIHOOD = Decimal("1.0")


@dataclass(frozen=True)
class Priority:
    score: int
    reasons: list[str]


def finding_priority(
    *,
    cvss_score: float | None,
    severity: str,
    known_exploited: bool,
    epss_percentile: float | None,
) -> Priority:
    reasons: list[str] = []

    if cvss_score is not None:
        impact = _decimal(cvss_score) / 10
        reasons.append(f"CVSS {cvss_score:.1f} → ущерб {_text(impact)}")
    else:
        impact = SEVERITY_IMPACT.get(severity, SEVERITY_IMPACT["unknown"])
        reasons.append(f"CVSS нет, severity {severity} → ущерб {_text(impact)}")

    if known_exploited:
        likelihood = KEV_LIKELIHOOD
        reasons.append(f"в каталоге KEV (эксплуатируется) → вероятность {_text(likelihood)}")
    elif epss_percentile is not None:
        likelihood = _decimal(epss_percentile)
        reasons.append(f"не в KEV, EPSS-перцентиль {_text(likelihood)} → вероятность {_text(likelihood)}")
    else:
        likelihood = UNKNOWN_LIKELIHOOD
        reasons.append(f"не в KEV, EPSS нет → вероятность {_text(likelihood)}")

    score = int((100 * impact * likelihood).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    reasons.append(f"приоритет = 100 × {_text(impact)} × {_text(likelihood)} = {score}")
    return Priority(score=score, reasons=reasons)


def _decimal(value: float) -> Decimal:
    # Through str: 0.87 stays 0.87 instead of 0.8699999999999999...
    return Decimal(str(value))


def _text(value: Decimal) -> str:
    """0.81 → "0.81", 1 → "1.0", 0 → "0.0": short, but always a fraction."""
    text = format(value.normalize(), "f")
    return text if "." in text else f"{text}.0"
