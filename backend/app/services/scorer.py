def compute_composite_priority_score(
    cvss_v3_score: float,
    epss_score: float,
    in_cisa_kev: bool,
    has_public_poc: bool,
) -> float:
    """Compute composite risk score (0-100) from KEV + EPSS + CVSS + PoC."""
    score = (
        (cvss_v3_score / 10.0) * 35.0
        + epss_score * 35.0
        + (20.0 if in_cisa_kev else 0.0)
        + (10.0 if has_public_poc else 0.0)
    )
    return round(min(100.0, score), 1)
