import zipfile
import zlib
from pathlib import Path
from typing import Any

import yara

from apkscan.constants import MAX_YARA_ENTRY_SIZE, YARA_FILE_NAME_VARIABLE
from apkscan.exceptions import InvalidRuleError
from apkscan.models import Finding, FindingSource, Severity


def loadYaraRules(yaraDirectory: Path) -> Any:
    ruleFiles: dict[str, str] = {}

    for ruleFile in sorted(yaraDirectory.glob("*.yar")):
        ruleFiles[ruleFile.stem] = str(ruleFile)

    if len(ruleFiles) == 0:
        raise InvalidRuleError("Ve složce " + str(yaraDirectory) + " nejsou žádná YARA pravidla")

    try:
        yaraRules = yara.compile(
            filepaths = ruleFiles,
            externals = {YARA_FILE_NAME_VARIABLE: ""}
        )
    except yara.Error as error:
        raise InvalidRuleError("Neplatné YARA pravidlo: " + str(error)) from error

    for rule in yaraRules:
        if "category" not in rule.meta or "severity" not in rule.meta:
            raise InvalidRuleError("YARA pravidlo " + rule.identifier + " nemá category a severity")

        try:
            Severity(rule.meta["severity"])
        except ValueError as error:
            message = "YARA pravidlo " + rule.identifier + " má neznámou závažnost"
            raise InvalidRuleError(message) from error

    return yaraRules


def scanApkWithYara(apkPath: Path, yaraRules: Any) -> list[Finding]:
    evidenceByRule: dict[str, list[str]] = {}
    metaByRule: dict[str, dict[str, Any]] = {}

    with zipfile.ZipFile(apkPath) as apkArchive:
        for entry in apkArchive.infolist():
            if entry.is_dir() or entry.file_size > MAX_YARA_ENTRY_SIZE:
                continue

            try:
                data = apkArchive.read(entry)
            except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error):
                continue

            matches = yaraRules.match(
                data = data,
                externals = {YARA_FILE_NAME_VARIABLE: entry.filename}
            )

            for match in matches:
                if match.rule not in evidenceByRule:
                    evidenceByRule[match.rule] = []
                    metaByRule[match.rule] = match.meta
                evidenceByRule[match.rule].append("file: " + entry.filename)

    findings: list[Finding] = []
    for ruleId, evidence in evidenceByRule.items():
        findings.append(
            Finding(
                ruleId = ruleId,
                source = FindingSource.YARA,
                severity = Severity(metaByRule[ruleId]["severity"]),
                category = metaByRule[ruleId]["category"],
                evidence = evidence
            )
        )

    return findings
