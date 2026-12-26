from apkscan.constants import (
    IOC_ALLOWED_DOMAINS,
    IOC_IGNORED_IP_PREFIXES,
    IPV4_PATTERN,
    URL_PATTERN,
)
from apkscan.models import Iocs


def extractIocs(strings: set[str], versionName: str | None) -> Iocs:
    urls: set[str] = set()
    domains: set[str] = set()
    ipAddresses: set[str] = set()

    for value in strings:
        for urlMatch in URL_PATTERN.finditer(value):
            host = urlMatch.group("host").lower()

            isAllowed = False
            for allowedDomain in IOC_ALLOWED_DOMAINS:
                if host == allowedDomain or host.endswith("." + allowedDomain):
                    isAllowed = True
                    break

            if isAllowed:
                continue

            urls.add(urlMatch.group(0))
            if IPV4_PATTERN.fullmatch(host) is None:
                domains.add(host)

        for ipMatch in IPV4_PATTERN.finditer(value):
            ipAddress = ipMatch.group(0)

            if ipAddress == versionName or ipAddress.startswith(IOC_IGNORED_IP_PREFIXES):
                continue

            isValid = True
            for octet in ipAddress.split("."):
                if int(octet) > 255:
                    isValid = False
                    break

            if isValid:
                ipAddresses.add(ipAddress)

    return Iocs(
        urls = sorted(urls),
        domains = sorted(domains),
        ipAddresses = sorted(ipAddresses)
    )
