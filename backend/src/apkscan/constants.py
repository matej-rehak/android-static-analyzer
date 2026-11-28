from pathlib import Path

from apkscan.models import ComponentType, RiskLevel, Severity

HASH_CHUNK_SIZE = 65536

# ZIP začíná těmito čtyřmi bajty
ZIP_MAGIC = b"PK\x03\x04"

ANDROID_NAMESPACE = "{http://schemas.android.com/apk/res/android}"

PERMISSIONS_GROUP = "permissions"
INTENT_ACTIONS_GROUP = "intentActions"

COMPONENT_TAGS = {
    "activity": ComponentType.ACTIVITY,
    "activity-alias": ComponentType.ACTIVITY,
    "service": ComponentType.SERVICE,
    "receiver": ComponentType.RECEIVER,
    "provider": ComponentType.PROVIDER,
}

PROVIDER_EXPORT_CHANGE_SDK = 17

SEVERITY_WEIGHTS = {
    Severity.INFO: 0.0,
    Severity.LOW: 0.1,
    Severity.MEDIUM: 0.3,
    Severity.HIGH: 0.6,
    Severity.CRITICAL: 0.9,
}

RISK_LEVEL_THRESHOLDS = [
    (80.0, RiskLevel.CRITICAL),
    (50.0, RiskLevel.HIGH),
    (20.0, RiskLevel.MEDIUM),
    (0.0, RiskLevel.LOW),
]

ML_PREDICTION_WEIGHT = 0.5

DEFAULT_RULES_DIRECTORY = Path(__file__).resolve().parents[3] / "rules" / "patterns"
