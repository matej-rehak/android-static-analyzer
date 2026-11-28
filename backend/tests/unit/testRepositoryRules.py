from pathlib import Path

from apkscan.constants import PERMISSIONS_GROUP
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
