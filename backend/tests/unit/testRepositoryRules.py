from pathlib import Path

from apkscan.constants import (
    API_CALLS_GROUP,
    API_CATEGORIES_GROUP,
    PERMISSIONS_GROUP,
    STRINGS_GROUP,
)
from apkscan.models import Component, ComponentType, Features
from apkscan.rules import evaluateRules, loadRules

RULES_DIRECTORY = Path(__file__).resolve().parents[3] / "rules" / "patterns"


def testRepositoryRulesAreValid():
    rules = loadRules(RULES_DIRECTORY)

    assert len(rules) > 0
    for rule in rules:
        assert rule.id == rule.id.upper()
        assert rule.description.strip() != ""


def testSmsInterceptRuleDetectsSmsStealer():
    rules = loadRules(RULES_DIRECTORY)
    smsStealer = Features(
        groups = {
            PERMISSIONS_GROUP: {"android.permission.RECEIVE_SMS"}
        },
        components = [
            Component(
                type = ComponentType.RECEIVER,
                name = "com.example.app.SmsReceiver",
                exported = True,
                intentActions = ["android.provider.Telephony.SMS_RECEIVED"]
            )
        ]
    )

    findings = evaluateRules(rules, smsStealer)

    foundRuleIds: list[str] = []
    for finding in findings:
        foundRuleIds.append(finding.ruleId)
    assert "SMS_INTERCEPT" in foundRuleIds


def testAppWithoutRiskyFeaturesHasNoFindings():
    rules = loadRules(RULES_DIRECTORY)
    harmlessApp = Features(
        groups = {
            PERMISSIONS_GROUP: {"android.permission.INTERNET"}
        },
        flags = {
            "debuggable": False
        }
    )

    findings = evaluateRules(rules, harmlessApp)

    assert findings == []

def testDeviceAdminLockRuleNeedsLockingApi():
    rules = loadRules(RULES_DIRECTORY)
    deviceAdminReceiver = Component(
        type = ComponentType.RECEIVER,
        name = "com.example.app.AdminReceiver",
        exported = True,
        intentActions = ["android.app.action.DEVICE_ADMIN_ENABLED"]
    )
    lockingApp = Features(
        groups = {
            API_CALLS_GROUP: {"Landroid/app/admin/DevicePolicyManager;->lockNow"}
        },
        components = [deviceAdminReceiver]
    )
    adminOnlyApp = Features(
        components = [deviceAdminReceiver]
    )

    lockingRuleIds: list[str] = []
    for finding in evaluateRules(rules, lockingApp):
        lockingRuleIds.append(finding.ruleId)
    adminOnlyRuleIds: list[str] = []
    for finding in evaluateRules(rules, adminOnlyApp):
        adminOnlyRuleIds.append(finding.ruleId)

    assert "DEVICE_ADMIN_LOCK" in lockingRuleIds
    assert "DEVICE_ADMIN_LOCK" not in adminOnlyRuleIds
    assert "DEVICE_ADMIN" in adminOnlyRuleIds

def testRootRuleNeedsShellAndSuPath():
    rules = loadRules(RULES_DIRECTORY)
    rootApp = Features(
        groups = {
            API_CATEGORIES_GROUP: {"exec"},
            STRINGS_GROUP: {"/system/xbin/su"}
        }
    )
    rootCheckOnlyApp = Features(
        groups = {
            STRINGS_GROUP: {"/system/xbin/su"}
        }
    )

    rootRuleIds: list[str] = []
    for finding in evaluateRules(rules, rootApp):
        rootRuleIds.append(finding.ruleId)
    rootCheckRuleIds: list[str] = []
    for finding in evaluateRules(rules, rootCheckOnlyApp):
        rootCheckRuleIds.append(finding.ruleId)

    assert "ROOT_COMMAND_EXEC" in rootRuleIds
    assert "ROOT_COMMAND_EXEC" not in rootCheckRuleIds
