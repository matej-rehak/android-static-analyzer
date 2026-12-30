from datetime import UTC, datetime

from apkscan.signature import extractSignature, extractSignatureFlags


class FakeName:
    def __init__(self, native: dict[str, str], humanFriendly: str) -> None:
        self.native = native
        self.human_friendly = humanFriendly


class FakeCertificate:
    def __init__(self, subject: dict[str, str], humanFriendly: str) -> None:
        self.subject = FakeName(subject, humanFriendly)
        self.issuer = FakeName(subject, humanFriendly)
        self.sha256 = bytes.fromhex("a40d")
        self.not_valid_before = datetime(2008, 2, 29, tzinfo = UTC)
        self.not_valid_after = datetime(2035, 7, 17, tzinfo = UTC)


class FakeApk:
    def __init__(
        self,
        certificates: list[FakeCertificate],
        signedV1: bool,
        signedV2: bool,
        signedV3: bool
    ) -> None:
        self.certificates = certificates
        self.signedV1 = signedV1
        self.signedV2 = signedV2
        self.signedV3 = signedV3

    def get_certificates(self) -> list[FakeCertificate]:
        return self.certificates

    def is_signed_v1(self) -> bool:
        return self.signedV1

    def is_signed_v2(self) -> bool:
        return self.signedV2

    def is_signed_v3(self) -> bool:
        return self.signedV3


def testSignatureIsReadFromApk():
    apk = FakeApk(
        certificates = [FakeCertificate({"common_name": "Jan Novak"}, "Common Name: Jan Novak")],
        signedV1 = True,
        signedV2 = True,
        signedV3 = False
    )

    signature = extractSignature(apk)

    assert signature.schemes == ["v1", "v2"]
    assert signature.certificates[0].sha256 == "a40d"
    assert signature.certificates[0].subject == "Common Name: Jan Novak"


def testDebugCertificateIsDetected():
    apk = FakeApk(
        certificates = [FakeCertificate({"common_name": "Android Debug"}, "")],
        signedV1 = True,
        signedV2 = True,
        signedV3 = False
    )

    flags = extractSignatureFlags(apk)

    assert flags["debugCertificate"] is True
    assert flags["aospTestCertificate"] is False
    assert flags["v1SignatureOnly"] is False


def testAospTestCertificateIsDetected():
    apk = FakeApk(
        certificates = [
            FakeCertificate({"email_address": "android@android.com", "common_name": "Android"}, "")
        ],
        signedV1 = True,
        signedV2 = False,
        signedV3 = False
    )

    flags = extractSignatureFlags(apk)

    assert flags["aospTestCertificate"] is True
    assert flags["debugCertificate"] is False
    assert flags["v1SignatureOnly"] is True
