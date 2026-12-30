import os
import zipfile
from pathlib import Path

import pytest

from apkscan.constants import DEFAULT_YARA_DIRECTORY
from apkscan.exceptions import InvalidRuleError
from apkscan.models import FindingSource, Severity
from apkscan.scanner import loadYaraRules, scanApkWithYara

DEX_HEADER = b"dex\n035\x00"


def createApk(apkPath: Path, entries: dict[str, bytes]) -> None:
    with zipfile.ZipFile(apkPath, "w") as apkArchive:
        for entryName, data in entries.items():
            apkArchive.writestr(entryName, data)


def testRepositoryYaraRulesAreValid():
    yaraRules = loadYaraRules(DEFAULT_YARA_DIRECTORY)

    ruleIds: list[str] = []
    for rule in yaraRules:
        ruleIds.append(rule.identifier)
    assert "HIDDEN_DEX_PAYLOAD" in ruleIds


def testRuleWithUnknownSeverityIsRejected(tmp_path: Path):
    (tmp_path / "bad.yar").write_text(
        'rule BAD { meta: category = "test" severity = "extreme" condition: true }'
    )

    with pytest.raises(InvalidRuleError):
        loadYaraRules(tmp_path)


def testDirectoryWithoutRulesIsRejected(tmp_path: Path):
    with pytest.raises(InvalidRuleError):
        loadYaraRules(tmp_path)


def testDexHiddenInAssetsIsFound(tmp_path: Path):
    apkPath = tmp_path / "dropper.apk"
    createApk(
        apkPath,
        {
            "classes.dex": DEX_HEADER,
            "assets/payload.bin": DEX_HEADER
        }
    )

    findings = scanApkWithYara(apkPath, loadYaraRules(DEFAULT_YARA_DIRECTORY))

    assert len(findings) == 1
    assert findings[0].ruleId == "HIDDEN_DEX_PAYLOAD"
    assert findings[0].source == FindingSource.YARA
    assert findings[0].severity == Severity.HIGH
    assert findings[0].evidence == ["file: assets/payload.bin"]


def testMainDexFilesAreNotReported(tmp_path: Path):
    apkPath = tmp_path / "app.apk"
    createApk(
        apkPath,
        {
            "classes.dex": DEX_HEADER,
            "classes2.dex": DEX_HEADER
        }
    )

    findings = scanApkWithYara(apkPath, loadYaraRules(DEFAULT_YARA_DIRECTORY))

    assert findings == []


def testApkInsideApkIsFound(tmp_path: Path):
    innerApkPath = tmp_path / "inner.apk"
    createApk(innerApkPath, {"AndroidManifest.xml": b"manifest"})
    apkPath = tmp_path / "dropper.apk"
    createApk(
        apkPath,
        {
            "classes.dex": DEX_HEADER,
            "assets/update.dat": innerApkPath.read_bytes()
        }
    )

    findings = scanApkWithYara(apkPath, loadYaraRules(DEFAULT_YARA_DIRECTORY))

    assert len(findings) == 1
    assert findings[0].ruleId == "EMBEDDED_APK"
    assert findings[0].evidence == ["file: assets/update.dat"]

def testEncryptedFileInAssetsIsFound(tmp_path: Path):
    apkPath = tmp_path / "packed.apk"
    createApk(
        apkPath,
        {
            "classes.dex": DEX_HEADER,
            "assets/classes.dat": os.urandom(64 * 1024)
        }
    )

    findings = scanApkWithYara(apkPath, loadYaraRules(DEFAULT_YARA_DIRECTORY))

    assert len(findings) == 1
    assert findings[0].ruleId == "ENCRYPTED_PAYLOAD"
    assert findings[0].evidence == ["file: assets/classes.dat"]


def testCompressedImageInAssetsIsNotReported(tmp_path: Path):
    apkPath = tmp_path / "game.apk"
    createApk(
        apkPath,
        {
            "classes.dex": DEX_HEADER,
            "assets/background.png": b"\x89PNG\r\n\x1a\n" + os.urandom(64 * 1024),
            "assets/small.bin": os.urandom(1024)
        }
    )

    findings = scanApkWithYara(apkPath, loadYaraRules(DEFAULT_YARA_DIRECTORY))

    assert findings == []

def testKnownPackerLibraryIsFound(tmp_path: Path):
    apkPath = tmp_path / "packed.apk"
    createApk(
        apkPath,
        {
            "classes.dex": DEX_HEADER,
            "lib/armeabi-v7a/libjiagu.so": b"\x7fELF"
        }
    )

    findings = scanApkWithYara(apkPath, loadYaraRules(DEFAULT_YARA_DIRECTORY))

    assert len(findings) == 1
    assert findings[0].ruleId == "KNOWN_PACKER"
    assert findings[0].evidence == ["file: lib/armeabi-v7a/libjiagu.so"]
