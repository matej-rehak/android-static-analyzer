import re

from apkscan.constants import API_CALLS_GROUP, API_CATEGORIES_GROUP, MAX_STRING_LENGTH
from apkscan.dex import extractApiFeatures, extractStrings


class FakeMethod:
    def __init__(self, callers: list[str]) -> None:
        self.callers = callers

    def get_xref_from(self) -> list[str]:
        return self.callers

class FakeString:
    def __init__(self, value: str) -> None:
        self.value = value

    def get_value(self) -> str:
        return self.value


class FakeAnalysis:
    def __init__(
        self,
        methods: dict[tuple[str, str], FakeMethod],
        strings: list[str] | None = None
    ) -> None:
        self.methods = methods
        self.strings = strings

    def find_methods(self, classname: str, methodname: str) -> list[FakeMethod]:
        found: list[FakeMethod] = []
        for (className, methodName), method in self.methods.items():

            if re.match(classname, className) and re.match(methodname, methodName):
                found.append(method)

        return found

    def get_strings(self) -> list[FakeString]:
        fakeStrings: list[FakeString] = []
        if self.strings is not None:

            for value in self.strings:
                fakeStrings.append(FakeString(value))

        return fakeStrings


def testCalledSensitiveApiIsExtracted():
    analysis = FakeAnalysis(
        methods = {
            ("Landroid/telephony/SmsManager;", "sendTextMessage"): FakeMethod(
                callers = ["Lcom/example/Sender;->send"]
            )
        }
    )

    apiFeatures = extractApiFeatures(analysis)

    assert "Landroid/telephony/SmsManager;->sendTextMessage" in apiFeatures[API_CALLS_GROUP]
    assert "sms" in apiFeatures[API_CATEGORIES_GROUP]


def testReferencedButNeverCalledApiIsIgnored():
    analysis = FakeAnalysis(
        methods = {
            ("Landroid/telephony/SmsManager;", "sendTextMessage"): FakeMethod(
                callers = []
            )
        }
    )

    apiFeatures = extractApiFeatures(analysis)

    assert apiFeatures[API_CALLS_GROUP] == set()
    assert apiFeatures[API_CATEGORIES_GROUP] == set()


def testConstructorNameWithSpecialCharactersIsFound():
    analysis = FakeAnalysis(
        methods = {
            ("Ldalvik/system/DexClassLoader;", "<init>"): FakeMethod(
                callers = ["Lcom/example/Loader;->load"]
            )
        }
    )

    apiFeatures = extractApiFeatures(analysis)

    assert "Ldalvik/system/DexClassLoader;-><init>" in apiFeatures[API_CALLS_GROUP]
    assert "dynamicCode" in apiFeatures[API_CATEGORIES_GROUP]

def testMethodWithSamePrefixIsNotMatched():
    analysis = FakeAnalysis(
        methods = {
            ("Ljava/lang/Runtime;", "execHelper"): FakeMethod(
                callers = ["Lcom/example/Tool;->run"]
            )
        }
    )

    apiFeatures = extractApiFeatures(analysis)

    assert "exec" not in apiFeatures[API_CATEGORIES_GROUP]

def testStringsAreExtracted():
    analysis = FakeAnalysis(
        methods = {},
        strings = ["http://evil.example.com/gate.php", "Hello"]
    )

    strings = extractStrings(analysis)

    assert strings == {"http://evil.example.com/gate.php", "Hello"}


def testEmptyAndTooLongStringsAreSkipped():
    analysis = FakeAnalysis(
        methods = {},
        strings = ["", "a" * (MAX_STRING_LENGTH + 1), "ok"]
    )

    strings = extractStrings(analysis)

    assert strings == {"ok"}
