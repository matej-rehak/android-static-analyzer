from apkscan.constants import ML_PREDICTION_WEIGHT, RISK_LEVEL_THRESHOLDS, SEVERITY_WEIGHTS
from apkscan.models import Finding, MlPrediction, Risk, RiskLevel


def computeRisk(findings: list[Finding], mlPrediction: MlPrediction | None) -> Risk:
    # Noisy-OR: každý nález sníží pravděpodobnost, že je aplikace neškodná
    harmlessProbability = 1.0

    for finding in findings:
        harmlessProbability = harmlessProbability * (1.0 - SEVERITY_WEIGHTS[finding.severity])

    if mlPrediction is not None:
        mlWeight = ML_PREDICTION_WEIGHT * mlPrediction.probability
        harmlessProbability = harmlessProbability * (1.0 - mlWeight)

    score = round(100.0 * (1.0 - harmlessProbability), 2)

    level = RiskLevel.LOW

    for threshold, thresholdLevel in RISK_LEVEL_THRESHOLDS:
        if score >= threshold:
            level = thresholdLevel
            break

    return Risk(
        score = score,
        level = level
    )
