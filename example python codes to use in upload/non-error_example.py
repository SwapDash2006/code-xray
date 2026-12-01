import json
import math

def summarize_scores(scores):
    if not scores:
        return {"count": 0, "average": 0.0, "max": 0}
    avg = round(sum(scores) / len(scores), 2)
    return {
        "count": len(scores),
        "average": avg,
        "max": max(scores),
        "root_sum": round(math.sqrt(sum(scores)), 2),
    }

report = json.dumps(summarize_scores([82, 91, 76, 88]), indent=2)
print(report)