import json


# ----------------------------
# 🔐 GITLEAKS → MARKDOWN TABLE
# ----------------------------
def gitleaks_to_markdown(gitleaks_report):

    if not gitleaks_report:
        return "No Gitleaks findings."

    md = []
    md.append("| RuleID | File | Line | Secret | Description |")
    md.append("|--------|------|------|--------|-------------|")

    for f in gitleaks_report:
        md.append(
            f"| {f.get('RuleID')} | "
            f"{f.get('File')} | "
            f"{f.get('StartLine')} | "
            f"{(f.get('Secret') or '')[:20]}... | "
            f"{f.get('Description')} |"
        )

    return "\n".join(md)


def extract_cvss_full(vuln):

    cvss = vuln.get("CVSS", {})

    # Try GHSA first
    if "ghsa" in cvss:
        data = cvss["ghsa"]
        return data.get("V3Score", "N/A"), data.get("V3Vector", "N/A")

    # fallback NVD
    if "nvd" in cvss:
        data = cvss["nvd"]
        return data.get("V3Score", "N/A"), data.get("V3Vector", "N/A")

    return "N/A", "N/A"

def clean_text(text):
    if not text:
        return ""
    return text.replace("\n", " ").replace("|", " ")


# ----------------------------
# 🧨 TRIVY → MARKDOWN TABLE
# ----------------------------
def trivy_to_markdown(trivy_report):

    results = trivy_report.get("Results", [])
    rows = []

    for result in results:
        target = result.get("Target")

        for v in result.get("Vulnerabilities", []):

            cvss_score, cvss_vector = extract_cvss_full(v)

            rows.append({
                "cve": v.get("VulnerabilityID"),
                "pkg": v.get("PkgName"),
                "severity": v.get("Severity"),
                "version": v.get("InstalledVersion"),
                "fixed": v.get("FixedVersion"),
                "title": v.get("Title"),
                "description": v.get("Description"),
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "target": target
            })

    if not rows:
        return "No vulnerabilities found."

    md = []
    md.append("| CVE | Package | Severity | Version | Fixed | CVSS | Vector | Description | File |")
    md.append("|-----|--------|----------|---------|-------|------|--------|-------------|------|")

    for r in rows:
        md.append(
            f"| {r['cve']} | {r['pkg']} | {r['severity']} | "
            f"{r['version']} | {r['fixed']} | "
            f"{r['cvss_score']} | {r['cvss_vector']} | "
            f"{clean_text(r['description'])} | {r['target']} |"
        )

    return "\n".join(md)


def semgrep_to_markdown(report):
    rows = []

    for r in report.get("results", []):
        rows.append({
            "rule": r.get("check_id"),
            "severity": r.get("extra", {}).get("severity"),
            "message": r.get("extra", {}).get("message"),
            "file": r.get("path"),
            "line": r.get("start", {}).get("line"),
        })

    md = "| Rule | Severity | File | Line | Message |\n"
    md += "|------|----------|------|------|---------|\n"

    for row in rows:
        md += f"| {row['rule']} | {row['severity']} | {row['file']} | {row['line']} | {row['message']} |\n"

    return md