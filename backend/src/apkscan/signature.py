from typing import Any

from apkscan.constants import AOSP_TEST_CERTIFICATE_EMAIL, DEBUG_CERTIFICATE_COMMON_NAME
from apkscan.models import Certificate, FlagValue, Signature


def extractSignature(apk: Any) -> Signature:
    schemes: list[str] = []
    if apk.is_signed_v1():
        schemes.append("v1")
    if apk.is_signed_v2():
        schemes.append("v2")
    if apk.is_signed_v3():
        schemes.append("v3")

    certificates: list[Certificate] = []
    for certificate in apk.get_certificates():
        certificates.append(
            Certificate(
                sha256 = certificate.sha256.hex(),
                subject = certificate.subject.human_friendly,
                issuer = certificate.issuer.human_friendly,
                validFrom = certificate.not_valid_before,
                validTo = certificate.not_valid_after
            )
        )

    return Signature(
        schemes = schemes,
        certificates = certificates
    )


def extractSignatureFlags(apk: Any) -> dict[str, FlagValue]:
    debugCertificate = False
    aospTestCertificate = False

    for certificate in apk.get_certificates():
        subject = certificate.subject.native

        if subject.get("common_name") == DEBUG_CERTIFICATE_COMMON_NAME:
            debugCertificate = True
        if subject.get("email_address") == AOSP_TEST_CERTIFICATE_EMAIL:
            aospTestCertificate = True

    v1SignatureOnly = apk.is_signed_v1() and not apk.is_signed_v2() and not apk.is_signed_v3()

    return {
        "debugCertificate": debugCertificate,
        "aospTestCertificate": aospTestCertificate,
        "v1SignatureOnly": v1SignatureOnly
    }
