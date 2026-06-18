import subprocess
import json
import os

TRIVY_PATH = r"C:\tools\trivy\trivy.exe"

def run_trivy_scan(repo_path):
    try:
        output_file = os.path.join(repo_path, "trivy_report.json")

        command = [
            TRIVY_PATH,
            "fs",
            repo_path,
            "--format",
            "json",
            "-o",
            output_file
        ]

        subprocess.run(command, capture_output=True, text=True)

        if not os.path.exists(output_file):
            return {"status": "failed", "error": "No report generated"}

        with open(output_file, "r") as f:
            data = json.load(f)

        return {
            "status": "completed",
            "report": data
        }

    except Exception as e:
        return {"status": "error", "error": str(e)}