import json
from datetime import datetime

LOG_FILE = "compliance_audit.log"

def log_scan_event(repo, findings_count, risk_level, dora_analysis):
    entry = {
        "timestamp": datetime.utcnow().isoformat(),
        "repository": repo,
        "findings_count": findings_count,
        "risk_level": risk_level,
        "dora_analysis": dora_analysis
    }

    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")
        