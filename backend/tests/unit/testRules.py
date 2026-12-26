from pathlib import Path

import pytest

from apkscan.constants import (
    API_CALLS_GROUP,
    API_CATEGORIES_GROUP,
    INTENT_ACTIONS_GROUP,
    PERMISSIONS_GROUP,
    STRINGS_GROUP,
)
from apkscan.exceptions import InvalidRuleError
from apkscan.models import (
    Component,
    ComponentCondition,
    ComponentType,
    Features,
    Rule,
    RuleCondition,
    Severity,
)
from apkscan.rules import evaluateRules, loadRules

VALID_RULE = """
rules:
  - id: SMS_INTERCEPT
    name: Zachytávání příchozích SMS
    category: fraud
    severity: critical
    mitre: [T1582]
    description: Testovací pravidlo.
    allOf:
      - permission: android.permission.RECEIVE_SMS
      - component:
          type: receiver
          exported: true
          action: android.provider.Telephony.SMS_RECEIVED
"""


def writeRulesFile(directory: Path, fileName: str, content: str) -> None:
    filePath = directory / fileName
    filePath.write_text(content, encoding="utf-8")


def testValidRuleIsLoaded(tmp_path: Path):
    writeRulesFile(tmp_path, "fraud.yaml", VALID_RULE)

    rules = loadRules(tmp_path)

    assert len(rules) == 1
    assert rules[0].id == "SMS_INTERCEPT"
    assert rules[0].severity == Severity.CRITICAL
    assert rules[0].allOf[1].component is not None
    assert rules[0].allOf[1].component.type == ComponentType.RECEIVER


def testDuplicateRuleIdIsRejected(tmp_path: Path):
    writeRulesFile(tmp_path, "first.yaml", VALID_RULE)
    writeRulesFile(tmp_path, "second.yaml", VALID_RULE)

    with pytest.raises(InvalidRuleError, match="definované vícekrát"):
        loadRules(tmp_path)


def testConditionWithTwoTypesIsRejected(tmp_path: Path):
    content = """
rules:
  - id: BROKEN
    name: Rozbité pravidlo
    category: test
    severity: low
    description: Podmínka má dva typy.
    allOf:
      - permission: android.permission.INTERNET
        flag: debuggable
"""
    writeRulesFile(tmp_path, "broken.yaml", content)

    with pytest.raises(InvalidRuleError, match="právě jeden typ"):
        loadRules(tmp_path)


def testUnknownSeverityIsRejected(tmp_path: Path):
    content = VALID_RULE.replace("severity: critical", "severity: extreme")
    writeRulesFile(tmp_path, "fraud.yaml", content)

    with pytest.raises(InvalidRuleError):
        loadRules(tmp_path)


def testTypoInConditionIsRejected(tmp_path: Path):
    content = VALID_RULE.replace(
        "- permission:",
        "- permision:"
    )
    writeRulesFile(tmp_path, "fraud.yaml", content)

    with pytest.raises(InvalidRuleError):
        loadRules(tmp_path)


def testFileWithoutRulesListIsRejected(tmp_path: Path):
    writeRulesFile(tmp_path, "empty.yaml", "nic: tady\n")

    with pytest.raises(InvalidRuleError):
        loadRules(tmp_path)

def createSmsInterceptRule() -> Rule:
    return Rule(
        id = "SMS_INTERCEPT",
        name = "Zachytávání příchozích SMS",
        category = "fraud",
        severity = Severity.CRITICAL,
        description = "Testovací pravidlo.",
        allOf = [
            RuleCondition(
                permission = "android.permission.RECEIVE_SMS"
            ),
            RuleCondition(
                component = ComponentCondition(
                    type = ComponentType.RECEIVER,
                    exported = True,
                    action = "android.provider.Telephony.SMS_RECEIVED"
                )
            ),
        ]
    )


def createSmsReceiver(exported: bool) -> Component:
    return Component(
        type = ComponentType.RECEIVER,
        name = "com.example.app.SmsReceiver",
        exported = exported,
        intentActions = ["android.provider.Telephony.SMS_RECEIVED"]
    )


def testMatchingAppProducesFindingWithEvidence():
    features = Features(
        groups = {
            PERMISSIONS_GROUP: {"android.permission.RECEIVE_SMS"}
        },
        components = [createSmsReceiver(exported = True)]
    )

    findings = evaluateRules([createSmsInterceptRule()], features)

    assert len(findings) == 1
    assert findings[0].ruleId == "SMS_INTERCEPT"
    assert findings[0].severity == Severity.CRITICAL
    assert "permission: android.permission.RECEIVE_SMS" in findings[0].evidence
    assert "component: com.example.app.SmsReceiver" in findings[0].evidence


def testMissingPermissionProducesNoFinding():
    features = Features(
        components = [createSmsReceiver(exported = True)]
    )

    findings = evaluateRules([createSmsInterceptRule()], features)

    assert findings == []


def testNotExportedReceiverProducesNoFinding():
    features = Features(
        groups = {
            PERMISSIONS_GROUP: {"android.permission.RECEIVE_SMS"}
        },
        components = [createSmsReceiver(exported = False)]
    )

    findings = evaluateRules([createSmsInterceptRule()], features)

    assert findings == []


def testAnyOfNeedsAtLeastOneCondition():
    rule = Rule(
        id = "BOOT_PERSISTENCE",
        name = "Spuštění po startu zařízení",
        category = "evasion",
        severity = Severity.LOW,
        description = "Testovací pravidlo.",
        allOf = [
            RuleCondition(
                permission = "android.permission.RECEIVE_BOOT_COMPLETED"
            ),
        ],
        anyOf = [
            RuleCondition(
                intentAction = "android.intent.action.BOOT_COMPLETED"
            ),
            RuleCondition(
                intentAction = "android.intent.action.QUICKBOOT_POWERON"
            ),
        ]
    )
    withAction = Features(
        groups = {
            PERMISSIONS_GROUP: {"android.permission.RECEIVE_BOOT_COMPLETED"},
            INTENT_ACTIONS_GROUP: {"android.intent.action.BOOT_COMPLETED"}
        }
    )
    withoutAction = Features(
        groups = {
            PERMISSIONS_GROUP: {"android.permission.RECEIVE_BOOT_COMPLETED"}
        }
    )

    assert len(evaluateRules([rule], withAction)) == 1
    assert evaluateRules([rule], withoutAction) == []


def testFlagConditionMatchesOnlyTrue():
    rule = Rule(
        id = "DEBUGGABLE_APP",
        name = "Laditelná aplikace",
        category = "misconfiguration",
        severity = Severity.MEDIUM,
        description = "Testovací pravidlo.",
        allOf = [
            RuleCondition(
                flag = "debuggable"
            ),
        ]
    )
    debuggableApp = Features(
        flags = {"debuggable": True}
    )
    normalApp = Features(
        flags = {"debuggable": False}
    )

    assert len(evaluateRules([rule], debuggableApp)) == 1
    assert evaluateRules([rule], normalApp) == []

def testApiConditionMatchesCalledApi():
    rule = Rule(
        id = "DEVICE_ADMIN_LOCK",
        name = "Zamykání obrazovky správcem zařízení",
        category = "ransomware",
        severity = Severity.CRITICAL,
        description = "Testovací pravidlo.",
        allOf = [
            RuleCondition(
                api = "Landroid/app/admin/DevicePolicyManager;->lockNow"
            ),
        ]
    )
    lockingApp = Features(
        groups = {
            API_CALLS_GROUP: {"Landroid/app/admin/DevicePolicyManager;->lockNow"}
        }
    )
    normalApp = Features()

    findings = evaluateRules([rule], lockingApp)

    assert len(findings) == 1
    assert findings[0].evidence == ["api: Landroid/app/admin/DevicePolicyManager;->lockNow"]
    assert evaluateRules([rule], normalApp) == []


def testApiCategoryConditionMatchesCategory():
    rule = Rule(
        id = "DYNAMIC_CODE_LOADING",
        name = "Načítání kódu za běhu",
        category = "evasion",
        severity = Severity.MEDIUM,
        description = "Testovací pravidlo.",
        allOf = [
            RuleCondition(
                apiCategory = "dynamicCode"
            ),
        ]
    )
    loadingApp = Features(
        groups = {
            API_CATEGORIES_GROUP: {"dynamicCode", "sms"}
        }
    )

    findings = evaluateRules([rule], loadingApp)

    assert len(findings) == 1
    assert findings[0].evidence == ["apiCategory: dynamicCode"]

def testStringConditionMatchesWholeString():
    rule = Rule(
        id = "ROOT_COMMAND_EXEC",
        name = "Spouštění příkazů jako root",
        category = "rooting",
        severity = Severity.HIGH,
        description = "Testovací pravidlo.",
        allOf = [
            RuleCondition(
                string = "su"
            ),
        ]
    )
    rootApp = Features(
        groups = {
            STRINGS_GROUP: {"su", "Hello"}
        }
    )
    normalApp = Features(
        groups = {
            STRINGS_GROUP: {"success", "result"}
        }
    )

    findings = evaluateRules([rule], rootApp)

    assert len(findings) == 1
    assert findings[0].evidence == ["string: su"]
    assert evaluateRules([rule], normalApp) == []
