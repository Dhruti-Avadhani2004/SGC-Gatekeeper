def extract_trivy_intelligence(trivy_report):
    critical_vulns = []
    high_vulns = []
    vulnerable_packages = {}

    for result in trivy_report.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            pkg = vuln.get("PkgName")
            severity = vuln.get("Severity")

            if pkg:
                vulnerable_packages[pkg] = vulnerable_packages.get(pkg, 0) + 1

            entry = {
                "package": pkg,
                "vulnerability": vuln.get("VulnerabilityID"),
                "severity": severity,
                "title": vuln.get("Title")
            }

            if severity == "CRITICAL":
                critical_vulns.append(entry)
            elif severity == "HIGH":
                high_vulns.append(entry)

    top_packages = sorted(
        vulnerable_packages.items(),
        key=lambda x: x[1],
        reverse=True
    )[:3]

    return {
        "top_vulnerable_packages": top_packages,
        "critical_vulnerabilities": critical_vulns[:5],
        "high_vulnerabilities": high_vulns[:5]
    }


def extract_gitleaks_intelligence(findings):
    type_count = {}

    for f in findings:
        rule = f.get("RuleID", "unknown")
        type_count[rule] = type_count.get(rule, 0) + 1

    return {
        "secret_types": type_count
    }


def correlate_risks(gitleaks_data, trivy_data):
    insights = []

    if "generic-api-key" in gitleaks_data.get("secret_types", {}):
        if len(trivy_data.get("critical_vulnerabilities", [])) > 0:
            insights.append({
                "type": "Compound Risk",
                "message": "Exposed API key + critical vulnerable dependencies",
                "severity": "CRITICAL"
            })

    if "private-key" in gitleaks_data.get("secret_types", {}):
        insights.append({
            "type": "Cryptographic Compromise",
            "message": "Private key exposure detected",
            "severity": "CRITICAL"
        })

    return insights


def extract_semgrep_intelligence(report):
    results = report.get("results", [])

    severity_count = {
        "ERROR": 0,
        "WARNING": 0,
        "INFO": 0
    }

    top_rules = {}

    for r in results:
        severity = r.get("extra", {}).get("severity", "INFO")
        severity_count[severity] = severity_count.get(severity, 0) + 1

        rule = r.get("check_id")
        if rule:
            top_rules[rule] = top_rules.get(rule, 0) + 1

    return {
        "total_findings": len(results),
        "severity_breakdown": severity_count,
        "top_rules": sorted(top_rules.items(), key=lambda x: x[1], reverse=True)[:5]
    }