import re
from typing import Any

from apkscan.constants import API_CALLS_GROUP, API_CATEGORIES_GROUP, SENSITIVE_APIS


def extractApiFeatures(analysis: Any) -> dict[str, set[str]]:
    apiCalls: set[str] = set()
    apiCategories: set[str] = set()

    for className, methodName, category in SENSITIVE_APIS:

        methods = analysis.find_methods(
            classname = "^" + re.escape(className) + "$",
            methodname = "^" + re.escape(methodName) + "$"
        )

        for method in methods:
            if len(method.get_xref_from()) > 0:
                apiCalls.add(className + "->" + methodName)
                apiCategories.add(category)
                break

    return {
        API_CALLS_GROUP: apiCalls,
        API_CATEGORIES_GROUP: apiCategories
    }
