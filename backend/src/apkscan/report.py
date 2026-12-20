from apkscan.constants import STRINGS_GROUP
from apkscan.models import Report


def reportToJson(report: Report) -> str:
    return report.model_dump_json(
        indent = 2,
        exclude = {"features": {"groups": {STRINGS_GROUP}}}
    )
