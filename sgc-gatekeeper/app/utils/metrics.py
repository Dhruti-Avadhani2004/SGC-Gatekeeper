# def compute_metrics(gitleaks_findings, trivy_report, semgrep_report):

#     # -----------------------------
#     # 🔐 Gitleaks Metrics
#     # -----------------------------
#     gitleaks_count = len(gitleaks_report or [])

#     # -----------------------------
#     # 🧨 Trivy Metrics
#     # -----------------------------
#     unique_packages = set()
#     unique_cves = set()

#     for result in trivy_report.get("Results", []):
#         for vuln in result.get("Vulnerabilities", []):

#             pkg = vuln.get("PkgName")
#             version = vuln.get("InstalledVersion")
#             cve = vuln.get("VulnerabilityID")

#             # Unique package+version
#             if pkg and version:
#                 unique_packages.add(f"{pkg}:{version}")

#             # Unique CVEs
#             if cve:
#                 unique_cves.add(cve)

#     return {
#         "gitleaks_total": gitleaks_count,
#         "trivy_unique_packages": len(unique_packages),
#         "trivy_unique_cves": len(unique_cves)
#     }


def compute_metrics(gitleaks_findings, trivy_report):

    gitleaks_total = len(gitleaks_findings)

    trivy_results = trivy_report.get("Results", [])

    trivy_unique_packages = len(trivy_results)

    trivy_unique_cves = sum(
        len(r.get("Vulnerabilities", []) or [])
        for r in trivy_results
    )

    return {
        "gitleaks_total": gitleaks_total,
        "trivy_unique_packages": trivy_unique_packages,
        "trivy_unique_cves": trivy_unique_cves
    }