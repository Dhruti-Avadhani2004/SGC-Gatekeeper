# from fastapi import FastAPI
# from fastapi import Request
# import json
# from datetime import datetime
# from app.core.repo_cloner import clone_repo
# from fastapi import Request
# from app.core.repo_cloner import clone_repo
# from app.scanners.gitleaks_scanner import run_gitleaks
# from app.core.risk_mapper import map_gitleaks_to_dora
# from app.core.audit_logger import log_scan_event
# from app.core.risk_aggregator import aggregate_risks
# from app.scanners.trivy_scanner import run_trivy_scan
# from fastapi.middleware.cors import CORSMiddleware



# app = FastAPI(
#     title="SGC-Gatekeeper",
#     description="Security Toll Booth for GitHub Supply Chain",
#     version="0.1"
# )

# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=["http://localhost:3000"],
#     allow_credentials=True,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )


# @app.get("/")
# def root():
#     return {
#         "service": "SGC-Gatekeeper",
#         "mode": "development",
#         "description": "Security Toll Booth for GitHub Supply Chain"
#     }


# @app.get("/health")
# def health():
#     return {
#         "status": "SGC-Gatekeeper alive"
#     }


# from app.core.intelligence import (
#     extract_trivy_intelligence,
#     extract_gitleaks_intelligence,
#     correlate_risks
# )


# @app.post("/webhook")
# async def github_webhook(request: Request):
#     payload = await request.json()

#     repo_full_name = payload.get("repository", {}).get("full_name")
#     clone_url = payload.get("repository", {}).get("clone_url")

#     if not repo_full_name:
#         return {"error": "Missing repository info"}

#     if not clone_url:
#         clone_url = f"https://github.com/{repo_full_name}.git"

#     print(f"📡 Incoming repo: {repo_full_name}")

#     # STEP 1: Clone repo
#     clone_result = clone_repo(clone_url, repo_full_name)

#     if clone_result["status"] != "success":
#         return {
#             "repo": repo_full_name,
#             "status": "clone_failed",
#             "error": clone_result.get("error")
#         }

#     repo_path = clone_result["local_path"]
#     print(f"📂 Repo cloned at: {repo_path}")

#     # STEP 2: Gitleaks
#     scan_result = run_gitleaks(repo_path)
#     print(f"🔍 Gitleaks findings: {scan_result['findings_count']}")

#     # STEP 3: Trivy
#     trivy_result = run_trivy_scan(repo_path)
#     print("🛡️ Trivy scan completed")

#     # STEP 4: DORA Mapping
#     mapped_results = map_gitleaks_to_dora(scan_result.get("findings", []))
#     aggregated_results = aggregate_risks(mapped_results)

#     # STEP 5: Intelligence Layer
#     trivy_report = trivy_result.get("report", {})

#     trivy_intel = extract_trivy_intelligence(trivy_report)
#     gitleaks_intel = extract_gitleaks_intelligence(scan_result.get("findings", []))
#     correlated = correlate_risks(gitleaks_intel, trivy_intel)

#     # STEP 6: Risk Logic
#     risk_level = "LOW"
#     if scan_result["findings_count"] > 0:
#         risk_level = "HIGH"

#     # STEP 7: Logging
#     log_scan_event(
#         repo_full_name,
#         scan_result["findings_count"],
#         risk_level,
#         mapped_results
#     )

    

#     # FINAL RESPONSE
    
#     return {
#         "repo": repo_full_name,
#         "clone_status": "success",
#         "scan_status": scan_result["status"],
#         "findings_count": scan_result["findings_count"],
#         "risk_level": risk_level,

#         # 🔐 DORA
#         "dora_analysis": aggregated_results,

#         # 🔐 Gitleaks intelligence
#         "gitleaks_report": scan_result.get("findings", []),
#         "gitleaks_summary": gitleaks_intel,

#         # 🧨 Trivy intelligence
#         "trivy_report": trivy_result,
#         "trivy_intelligence": trivy_intel,

#         # 🧠 Correlated risks (THIS IS YOUR WOW)
#         "correlated_risks": correlated,

#         # 📊 Full raw report (for dashboard)
#         "trivy_full_report": trivy_report

        
#     }





from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.core.repo_cloner import clone_repo
from app.scanners.gitleaks_scanner import run_gitleaks
from app.scanners.trivy_scanner import run_trivy_scan

from app.core.risk_mapper import map_gitleaks_to_dora
from app.core.risk_aggregator import aggregate_risks
from app.core.audit_logger import log_scan_event
from app.utils.metrics import compute_metrics


from app.core.intelligence import (
    extract_trivy_intelligence,
    extract_gitleaks_intelligence,
    correlate_risks
)

from app.utils.report_to_markdown import (
    gitleaks_to_markdown,
    trivy_to_markdown
)

app = FastAPI(
    title="SGC-Gatekeeper",
    description="Security Toll Booth for GitHub Supply Chain",
    version="0.1"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {
        "service": "SGC-Gatekeeper",
        "mode": "development"
    }


@app.get("/health")
def health():
    return {"status": "alive"}


@app.post("/webhook")
async def github_webhook(request: Request):

    payload = await request.json()

    repo_full_name = payload.get("repository", {}).get("full_name")
    clone_url = payload.get("repository", {}).get("clone_url")

    if not repo_full_name:
        return {"error": "Missing repository info"}

    if not clone_url:
        clone_url = f"https://github.com/{repo_full_name}.git"

    print(f"📡 Incoming repo: {repo_full_name}")

    # -----------------------------
    # STEP 1: Clone
    # -----------------------------
    clone_result = clone_repo(clone_url, repo_full_name)

    if clone_result["status"] != "success":
        return {
            "repo": repo_full_name,
            "status": "clone_failed",
            "error": clone_result.get("error")
        }

    repo_path = clone_result["local_path"]

    # -----------------------------
    # STEP 2: Gitleaks
    # -----------------------------
    scan_result = run_gitleaks(repo_path)

    # -----------------------------
    # STEP 3: Trivy
    # -----------------------------
    trivy_result = run_trivy_scan(repo_path)
    trivy_report = trivy_result.get("report", {})


    # -----------------------------
    # STEP 4: Intelligence Layer
    # -----------------------------
    trivy_intel = extract_trivy_intelligence(trivy_report)
    gitleaks_intel = extract_gitleaks_intelligence(scan_result.get("findings", []))
    correlated = correlate_risks(gitleaks_intel, trivy_intel)

    # -----------------------------
    # STEP 5: DORA Mapping
    # -----------------------------
    mapped_results = map_gitleaks_to_dora(scan_result.get("findings", []))
    aggregated_results = aggregate_risks(mapped_results)

    # -----------------------------
    # STEP 6: Markdown Tables (🔥 NEW)
    # -----------------------------
    gitleaks_md = gitleaks_to_markdown(scan_result.get("findings", []))
    with open("app/utils/gitleaks_report.md", "w", encoding="utf-8") as f:
        f.write(gitleaks_md)

    
    trivy_md = trivy_to_markdown(trivy_report)
    with open("app/utils/trivy_report.md", "w", encoding="utf-8") as f:
        f.write(trivy_md)

    # -----------------------------
    # STEP 7: Risk Logic
    # -----------------------------
    risk_level = "LOW"

    if scan_result["findings_count"] > 0:
        risk_level = "HIGH"

    if len(trivy_intel.get("critical_vulnerabilities", [])) > 0:
        risk_level = "CRITICAL"

    # -----------------------------
    # STEP 8: Logging
    # -----------------------------
    log_scan_event(
        repo_full_name,
        scan_result["findings_count"],
        risk_level,
        mapped_results
    )

    metrics = compute_metrics(
    scan_result.get("findings", []),
    trivy_report
    )

    # ✅ Save metrics to JSON file
    import json

    with open("app/utils/metrics.json", "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=4)

    # -----------------------------
    # FINAL RESPONSE
    # -----------------------------
    return {
        "repo": repo_full_name,
        "clone_status": "success",
        "scan_status": scan_result["status"],

        "findings_count": scan_result["findings_count"],
        "risk_level": risk_level,
        "metrics": metrics,

        # 🔐 Gitleaks
        "gitleaks_report": scan_result.get("findings", []),
        "gitleaks_summary": gitleaks_intel,
        "gitleaks_markdown": gitleaks_md,

        # 🧨 Trivy
        "trivy_report": trivy_result,
        "trivy_intelligence": trivy_intel,
        "trivy_markdown": trivy_md,


        # 📊 Raw
        "trivy_full_report": trivy_report,

        # 🧠 Correlation
        "correlated_risks": correlated,

        # 📉 DORA (optional)
        "dora_analysis": aggregated_results,
    }
    

@app.get("/metrics")
def get_metrics():
    import json
    import os

    path = "app/utils/metrics.json"

    if not os.path.exists(path):
        return {"error": "metrics not found"}

    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

