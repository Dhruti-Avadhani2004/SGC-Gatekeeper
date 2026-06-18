from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.core.repo_cloner import clone_repo
from app.scanners.semgrep_scanner import run_semgrep_scan
from app.core.intelligence import extract_semgrep_intelligence
from app.utils.report_to_markdown import semgrep_to_markdown

import json
import os

app = FastAPI(
    title="SGC-Gatekeeper Semgrep Engine",
    description="Deep SAST Scan Engine",
    version="0.1"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.post("/semgrep-scan")
async def semgrep_scan(request: Request):

    payload = await request.json()

    repo_full_name = payload.get("repository", {}).get("full_name")
    clone_url = payload.get("repository", {}).get("clone_url")

    if not repo_full_name:
        return {"error": "Missing repository info"}

    if not clone_url:
        clone_url = f"https://github.com/{repo_full_name}.git"

    print(f"🧠 Semgrep Scan for: {repo_full_name}")

    # STEP 1: Clone repo
    clone_result = clone_repo(clone_url, repo_full_name)

    if clone_result["status"] != "success":
        return {"error": "clone failed"}

    repo_path = clone_result["local_path"]

    # STEP 2: Run Semgrep
    semgrep_result = run_semgrep_scan(repo_path)
    semgrep_report = semgrep_result.get("report", {})

    # STEP 3: Intelligence
    semgrep_intel = extract_semgrep_intelligence(semgrep_report)

    # STEP 4: Markdown
    semgrep_md = semgrep_to_markdown(semgrep_report)

    with open("app/utils/semgrep_report.md", "w", encoding="utf-8") as f:
        f.write(semgrep_md)

    # STEP 5: Count findings
    semgrep_total = len(semgrep_report.get("results", []))

    # Save metrics
    with open("app/utils/semgrep_metrics.json", "w") as f:
        json.dump({"semgrep_total": semgrep_total}, f, indent=4)

    return {
        "repo": repo_full_name,
        "semgrep_total": semgrep_total,
        "semgrep_report": semgrep_report,
        "semgrep_markdown": semgrep_md,
        "semgrep_intelligence": semgrep_intel
    }