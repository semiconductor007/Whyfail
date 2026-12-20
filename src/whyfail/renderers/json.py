import json
from dataclasses import asdict

from whyfail.utils.redaction import clean


def serialize(report, compact=False):
    data = clean(asdict(report))
    if compact:
        keep = set(report.ai["priority"])
        index = {row.check_id: row for row in report.results}
        pending = list(keep)
        while pending:
            for key in index[pending.pop()].evidence_ids:
                if key not in keep:
                    pending.append(key)
                    keep.add(key)
        data["results"] = [
            item
            for item in data["results"]
            if item["check_id"] in keep or item["status"] == "SKIP"
        ]
        data["ai"]["scope"] = (
            "Issues, evidence and skipped checks only. Summary covers full run."
        )
    return json.dumps(
        data, ensure_ascii=True, allow_nan=False, indent=None if compact else 2
    )
