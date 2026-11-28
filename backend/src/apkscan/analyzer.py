from datetime import UTC, datetime
from pathlib import Path

from apkscan import __version__
from apkscan.extractor import loadApk
from apkscan.manifest import extractManifestFeatures
from apkscan.models import Report
from apkscan.rules import evaluateRules, loadRules
from apkscan.scoring import computeRisk


def analyzeApk(apkPath: Path, rulesDirectory: Path) -> Report:
    loadedApk = loadApk(apkPath)
    features = extractManifestFeatures(loadedApk.apk, loadedApk.info.targetSdk)

    rules = loadRules(rulesDirectory)
    findings = evaluateRules(rules, features)
    risk = computeRisk(findings, None)

    return Report(
        toolVersion = __version__,
        analyzedAt = datetime.now(UTC),
        apk = loadedApk.info,
        risk = risk,
        findings = findings,
        features = features
    )
