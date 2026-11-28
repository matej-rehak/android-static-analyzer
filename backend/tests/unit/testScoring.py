from apkscan.models import Finding, FindingSource, MlPrediction, RiskLevel, Severity
from apkscan.scoring import computeRisk


def createFinding(severity: Severity) -> Finding:
    return Finding(
        ruleId = "TEST_RULE",
        source = FindingSource.PATTERN,
        severity = severity,
        category = "test"
    )


def testNoFindingsMeansZeroRisk():
    risk = computeRisk([], None)

    assert risk.score == 0.0
    assert risk.level == RiskLevel.LOW


def testSingleCriticalFindingIsCriticalRisk():
    risk = computeRisk([createFinding(Severity.CRITICAL)], None)

    assert risk.score == 90.0
    assert risk.level == RiskLevel.CRITICAL


def testTwoMediumFindingsCombineWithoutSimpleSum():
    findings = [
        createFinding(Severity.MEDIUM),
        createFinding(Severity.MEDIUM),
    ]

    risk = computeRisk(findings, None)

    assert risk.score == 51.0
    assert risk.level == RiskLevel.HIGH


def testManyLowFindingsNeverReachMaximum():
    findings: list[Finding] = []
    for _ in range(20):
        findings.append(createFinding(Severity.LOW))

    risk = computeRisk(findings, None)

    assert risk.score < 100.0
    assert risk.score == 87.84


def testSingleLowFindingIsLowRisk():
    risk = computeRisk([createFinding(Severity.LOW)], None)

    assert risk.score == 10.0
    assert risk.level == RiskLevel.LOW


def testMlPredictionAloneCannotExceedHalf():
    prediction = MlPrediction(
        probability = 1.0
    )

    risk = computeRisk([], prediction)

    assert risk.score == 50.0
    assert risk.level == RiskLevel.HIGH
