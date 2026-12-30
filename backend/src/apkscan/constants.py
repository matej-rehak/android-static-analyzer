import re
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

DEFAULT_YARA_DIRECTORY = Path(__file__).resolve().parents[3] / "rules" / "yara"
DEFAULT_RULES_DIRECTORY = Path(__file__).resolve().parents[3] / "rules" / "patterns"

API_CALLS_GROUP = "apiCalls"
API_CATEGORIES_GROUP = "apiCategories"

URL_PATTERN = re.compile(
    r"https?://(?P<host>[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d+)?(?:/[^\s\"'<>]*)?",
    re.IGNORECASE
)

IPV4_PATTERN = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IOC_IGNORED_IP_PREFIXES = ("0.", "127.", "255.")

IOC_ALLOWED_DOMAINS = [
    "android.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googlesyndication.com",
    "doubleclick.net",
    "firebaseio.com",
    "crashlytics.com",
    "facebook.com",
    "w3.org",
    "apache.org",
    "xmlpull.org",
    "xml.org",
    "adobe.com",
    "ietf.org",
    "example.com",
]

SUMMARY_FILE_NAME = "summary.csv"
SUMMARY_COLUMNS = ["fileName", "sha256", "score", "level", "ruleIds", "error"]

STRINGS_GROUP = "strings"
MAX_STRING_LENGTH = 512

SUMMARY_DELIMITER = ";"
SUMMARY_DECIMAL_SEPARATOR = ","

WINDOWS_VIRUS_INFECTED_ERROR = 225

DEBUG_CERTIFICATE_COMMON_NAME = "Android Debug"
AOSP_TEST_CERTIFICATE_EMAIL = "android@android.com"

YARA_FILE_NAME_VARIABLE = "fileName"
MAX_YARA_ENTRY_SIZE = 50 * 1024 * 1024

# Citlivá API, jejichž volání se v kódu aplikace hledá: (třída v notaci Dalvik, metoda, kategorie).
# Základ vychází ze sady „suspicious API calls“ Drebinu, kategorie podle MITRE ATT&CK.
SENSITIVE_APIS = [
    # T1582 SMS Control, T1636.004 SMS Messages
    ("Landroid/telephony/SmsManager;", "sendTextMessage", "sms"),
    ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage", "sms"),
    ("Landroid/telephony/SmsMessage;", "createFromPdu", "sms"),
    ("Landroid/content/BroadcastReceiver;", "abortBroadcast", "sms"),
    # T1426 System Information Discovery
    ("Landroid/telephony/TelephonyManager;", "getDeviceId", "deviceId"),
    ("Landroid/telephony/TelephonyManager;", "getImei", "deviceId"),
    ("Landroid/telephony/TelephonyManager;", "getSubscriberId", "deviceId"),
    ("Landroid/telephony/TelephonyManager;", "getLine1Number", "deviceId"),
    ("Landroid/telephony/TelephonyManager;", "getSimSerialNumber", "deviceId"),
    # T1623.001 Unix Shell
    ("Ljava/lang/Runtime;", "exec", "exec"),
    ("Ljava/lang/ProcessBuilder;", "start", "exec"),
    # T1407 Download New Code at Runtime
    ("Ldalvik/system/DexClassLoader;", "<init>", "dynamicCode"),
    ("Ldalvik/system/DexClassLoader;", "loadClass", "dynamicCode"),
    ("Ldalvik/system/PathClassLoader;", "<init>", "dynamicCode"),
    ("Ldalvik/system/InMemoryDexClassLoader;", "<init>", "dynamicCode"),
    # T1406 Obfuscated Files or Information
    ("Ljavax/crypto/Cipher;", "getInstance", "crypto"),
    ("Ljavax/crypto/Cipher;", "doFinal", "crypto"),
    # T1430 Location Tracking
    ("Landroid/location/LocationManager;", "getLastKnownLocation", "location"),
    ("Landroid/location/LocationManager;", "requestLocationUpdates", "location"),
    # T1512 Video Capture
    ("Landroid/hardware/Camera;", "open", "camera"),
    ("Landroid/hardware/camera2/CameraManager;", "openCamera", "camera"),
    # T1429 Audio Capture
    ("Landroid/media/AudioRecord;", "startRecording", "microphone"),
    ("Landroid/media/MediaRecorder;", "setAudioSource", "microphone"),
    # T1418 Software Discovery
    ("Landroid/content/pm/PackageManager;", "getInstalledApplications", "appEnumeration"),
    ("Landroid/content/pm/PackageManager;", "getInstalledPackages", "appEnumeration"),
    # T1628.001 Suppress Application Icon
    ("Landroid/content/pm/PackageManager;", "setComponentEnabledSetting", "hideIcon"),
    # T1626.001 Device Administrator Permissions
    ("Landroid/app/admin/DevicePolicyManager;", "lockNow", "deviceAdmin"),
    ("Landroid/app/admin/DevicePolicyManager;", "resetPassword", "deviceAdmin"),
    # T1417.002 GUI Input Capture
    ("Landroid/view/WindowManager;", "addView", "overlay"),
    # T1453 Abuse Accessibility Features
    ("Landroid/accessibilityservice/AccessibilityService;", "performGlobalAction", "accessibility"),
    ("Landroid/accessibilityservice/AccessibilityService;", "dispatchGesture", "accessibility"),
]
