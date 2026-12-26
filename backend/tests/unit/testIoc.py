from apkscan.ioc import extractIocs


def testUrlAndDomainAreExtracted():
    iocs = extractIocs({"http://evil-panel.ru/gate.php?id=1"}, None)

    assert iocs.urls == ["http://evil-panel.ru/gate.php?id=1"]
    assert iocs.domains == ["evil-panel.ru"]


def testUrlInsideLongerTextIsFound():
    iocs = extractIocs({'<a href="https://c2.example.net/api">odkaz</a>'}, None)

    assert iocs.urls == ["https://c2.example.net/api"]


def testAllowedDomainAndItsSubdomainAreSkipped():
    iocs = extractIocs(
        {"http://schemas.android.com/apk/res/android", "https://www.google.com/maps"},
        None
    )

    assert iocs.urls == []
    assert iocs.domains == []


def testTextWithoutHostIsNotUrl():
    iocs = extractIocs({"http://", "(?i:http|https|rtsp)://"}, None)

    assert iocs.urls == []


def testUrlWithIpAddressIsNotDomain():
    iocs = extractIocs({"http://91.215.85.12:8080/bot"}, None)

    assert iocs.urls == ["http://91.215.85.12:8080/bot"]
    assert iocs.domains == []
    assert iocs.ipAddresses == ["91.215.85.12"]


def testIgnoredAndInvalidIpAddressesAreSkipped():
    iocs = extractIocs({"0.0.0.0", "127.0.0.1", "255.255.255.0", "300.1.1.1"}, None)

    assert iocs.ipAddresses == []


def testVersionNameIsNotIpAddress():
    iocs = extractIocs({"1.2.3.4"}, "1.2.3.4")

    assert iocs.ipAddresses == []


def testPartOfLongerVersionIsNotIpAddress():
    iocs = extractIocs({"1.2.3.4.5"}, None)

    assert iocs.ipAddresses == []
