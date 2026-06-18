import subprocess
import os
import json

GITLEAKS_PATH = r"C:\tools\gitleaks\gitleaks.exe"


def run_gitleaks(repo_path: str):
    """
    Runs gitleaks on a repository and returns structured findings
    """

    output_file = os.path.join(repo_path, "gitleaks_report.json")

    try:
        # Run gitleaks scan
        subprocess.run(
            [
                GITLEAKS_PATH,
                "detect",
                "--source", repo_path,
                "--report-format", "json",
                "--report-path", output_file,
                "--no-git"
            ],
            capture_output=True,
            text=True
        )

        # Read results
        if os.path.exists(output_file):
            with open(output_file, "r", encoding="utf-8") as f:
                findings = json.load(f)
        else:
            findings = []

        return {
            "status": "completed",
            "findings_count": len(findings),
            "findings": findings
        }

    except Exception as e:
        return {
            "status": "failed",
            "error": str(e),
            "findings": []
        }