
from pathlib import Path

import yaml
from pydantic import ValidationError

from apkscan.constants import (
    API_CALLS_GROUP,
    API_CATEGORIES_GROUP,
    INTENT_ACTIONS_GROUP,
    PERMISSIONS_GROUP,
    STRINGS_GROUP,
)
from apkscan.exceptions import InvalidRuleError
from apkscan.models import Features, Finding, FindingSource, Rule, RuleCondition


def validateCondition(condition: RuleCondition, ruleId: str) -> None:
    conditionTypes = [
        condition.permission,
        condition.intentAction,
        condition.flag,
        condition.component,
        condition.api,
        condition.apiCategory,
        condition.string
    ]

    numberOfTypes = sum(
        value is not None for value in conditionTypes
    )

    if numberOfTypes != 1:
        raise InvalidRuleError("Podmínka v pravidle " + ruleId + " musí mít právě jeden typ")


def validateRule(rule: Rule) -> None:
    if not rule.allOf and not rule.anyOf:
        raise InvalidRuleError("Pravidlo " + rule.id + " nemá žádnou podmínku")

    for condition in rule.allOf:
        validateCondition(condition, rule.id)

    for condition in rule.anyOf:
        validateCondition(condition, rule.id)


def loadRules(rulesDirectory: Path) -> list[Rule]:
    rules = []
    seenIds = set()

    for rulesFile in sorted(rulesDirectory.glob("*.yaml")):
        try:
            content = yaml.safe_load(
                rulesFile.read_text(encoding="utf-8")
            )
        except yaml.YAMLError as error:
            message = ("Neplatný YAML soubor " + str(rulesFile) + ": " + str(error))
            raise InvalidRuleError(message) from error

        if not isinstance(content, dict) or "rules" not in content:
            raise InvalidRuleError("Soubor " + str(rulesFile) + " neobsahuje seznam rules")

        if not isinstance(content["rules"], list):
            raise InvalidRuleError("Soubor " + str(rulesFile) + " neobsahuje platný seznam rules")

        for ruleData in content["rules"]:
            try:
                rule = Rule.model_validate(ruleData)
            except ValidationError as error:
                message = ("Neplatné pravidlo v souboru " + str(rulesFile) + ": " + str(error))
                raise InvalidRuleError(message) from error

            if rule.id in seenIds:
                raise InvalidRuleError("Pravidlo " + rule.id + " je definované vícekrát")

            validateRule(rule)

            seenIds.add(rule.id)
            rules.append(rule)

    return rules

def matchCondition(condition: RuleCondition, features: Features) -> str | None:
    if condition.permission is not None:
        permissions = features.groups.get(PERMISSIONS_GROUP, set())

        if condition.permission in permissions:
            return "permission: " + condition.permission
        return None

    if condition.intentAction is not None:
        intentActions = features.groups.get(INTENT_ACTIONS_GROUP, set())

        if condition.intentAction in intentActions:
            return "intentAction: " + condition.intentAction
        return None

    if condition.flag is not None:
        if features.flags.get(condition.flag) is True:
            return "flag: " + condition.flag
        return None

    if condition.component is not None:
        expected = condition.component

        for component in features.components:
            if expected.type is not None and component.type != expected.type:
                continue
            if expected.exported is not None and component.exported != expected.exported:
                continue
            if expected.action is not None and expected.action not in component.intentActions:
                continue

            return "component: " + component.name

        return None

    if condition.api is not None:
        apiCalls = features.groups.get(API_CALLS_GROUP, set())

        if condition.api in apiCalls:
            return "api: " + condition.api
        return None

    if condition.apiCategory is not None:
        apiCategories = features.groups.get(API_CATEGORIES_GROUP, set())

        if condition.apiCategory in apiCategories:
            return "apiCategory: " + condition.apiCategory
        return None

    if condition.string is not None:
        strings = features.groups.get(STRINGS_GROUP, set())

        if condition.string in strings:
            return "string: " + condition.string
        return None

    return None


def evaluateRules(rules: list[Rule], features: Features) -> list[Finding]:
    findings: list[Finding] = []

    for rule in rules:
        evidence: list[str] = []

        allMatched = True
        for condition in rule.allOf:
            conditionEvidence = matchCondition(condition, features)

            if conditionEvidence is None:
                allMatched = False
                break

            evidence.append(conditionEvidence)

        if not allMatched:
            continue

        if len(rule.anyOf) > 0:
            anyMatched = False

            for condition in rule.anyOf:
                conditionEvidence = matchCondition(condition, features)

                if conditionEvidence is not None:
                    evidence.append(conditionEvidence)
                    anyMatched = True

            if not anyMatched:
                continue

        findings.append(
            Finding(
                ruleId = rule.id,
                source = FindingSource.PATTERN,
                severity = rule.severity,
                category = rule.category,
                evidence = evidence
            )
        )

    return findings
