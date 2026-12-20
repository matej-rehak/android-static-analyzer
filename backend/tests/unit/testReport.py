import json
from datetime import UTC, datetime

from apkscan.constants import STRINGS_GROUP
from apkscan.models import ApkInfo, Features, Report, Risk, RiskLevel
from apkscan.report import reportToJson


def testStringsAreNotWrittenToJson():
    report = Report(
        toolVersion = "0.1.0",
        analyzedAt = datetime.now(UTC),
        apk = ApkInfo(
            fileName = "app.apk",
            sizeBytes = 100,
            md5 = "a",
            sha1 = "b",
            sha256 = "c"
        ),
        risk = Risk(score = 0.0, level = RiskLevel.LOW),
        findings = [],
        features = Features(
            groups = {
                "permissions": {"android.permission.SEND_SMS"},
                STRINGS_GROUP: {"http://evil.example.com"}
            }
        )
    )

    reportData = json.loads(reportToJson(report))

    assert STRINGS_GROUP not in reportData["features"]["groups"]
    assert reportData["features"]["groups"]["permissions"] == ["android.permission.SEND_SMS"]
