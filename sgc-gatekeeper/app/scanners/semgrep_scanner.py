import subprocess
import json


def run_semgrep_scan(repo_path):
    try:
        result = subprocess.run(
            [
                "semgrep",
                "--config", "p/owasp-top-ten",
                "--config", "p/javascript",
                "--config", "p/python",
                "--json",
                repo_path
            ],
            capture_output=True,
            text=True
        )

        if result.returncode not in [0, 1]:
            return {
                "status": "error",
                "error": result.stderr
            }

        report = json.loads(result.stdout)

        return {
            "status": "success",
            "report": report
        }

    except Exception as e:
        return {
            "status": "error",
            "error": str(e)
        }