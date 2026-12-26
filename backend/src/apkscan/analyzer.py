from datetime import UTC, datetime
from pathlib import Path

from apkscan import __version__
from apkscan.constants import STRINGS_GROUP
from apkscan.dex import extractApiFeatures, extractStrings
from apkscan.extractor import loadApk
from apkscan.ioc import extractIocs
from apkscan.manifest import extractManifestFeatures
from apkscan.models import Report, Rule
from apkscan.rules import evaluateRules
from apkscan.scoring import computeRisk


def analyzeApk(apkPath: Path, rules: list[Rule]) -> Report:
    loadedApk = loadApk(apkPath)
    features = extractManifestFeatures(loadedApk.apk, loadedApk.info.targetSdk)

    apiFeatures = extractApiFeatures(loadedApk.analysis)

    for groupName, values in apiFeatures.items():
        features.groups[groupName] = values

    features.groups[STRINGS_GROUP] = extractStrings(loadedApk.analysis)
    iocs = extractIocs(features.groups[STRINGS_GROUP], loadedApk.info.versionName)

    findings = evaluateRules(rules, features)
    risk = computeRisk(findings, None)

    return Report(
        toolVersion = __version__,
        analyzedAt = datetime.now(UTC),
        apk = loadedApk.info,
        risk = risk,
        findings = findings,
        iocs = iocs,
        features = features
    )
