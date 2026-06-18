# def map_gitleaks_to_dora(findings):
#     mapped_results = []

#     for finding in findings:
#         rule_id = finding.get("RuleID", "").lower()

#         # DEFAULT STRUCTURE
#         result = {
#             "issue_type": "Unknown",
#             "severity": "MEDIUM",
#             "dora_pillars": [],
#             "impact": "",
#             "remediation": "",
#             "actions": []
#         }

#         # 🔥 PRIVATE KEY (STRONGEST SIGNAL)
#         if "private-key" in rule_id:
#             result.update({
#                 "issue_type": "Cryptographic Key Exposure",
#                 "severity": "CRITICAL",
#                 "dora_pillars": [
#                     "ICT Risk Management",
#                     "ICT-Related Incidents",
#                     "Information Sharing"
#                 ],
#                 "impact": "Severe compromise of encryption and authentication systems",
#                 "remediation": "Immediately revoke and rotate private keys",
#                 "actions": [
#                     "Trigger incident response",
#                     "Log as DORA reportable event",
#                     "Generate threat intelligence alert"
#                 ]
#             })

#         # 🔥 AWS / CLOUD
#         elif "aws" in rule_id:
#             result.update({
#                 "issue_type": "Cloud Credential Exposure",
#                 "severity": "HIGH",
#                 "dora_pillars": [
#                     "ICT Risk Management",
#                     "ICT Third-Party Risk",
#                     "ICT-Related Incidents"
#                 ],
#                 "impact": "Unauthorized access to cloud infrastructure",
#                 "remediation": "Rotate credentials and audit access logs",
#                 "actions": [
#                     "Trigger security alert",
#                     "Review third-party integrations"
#                 ]
#             })

#         # 🔥 GENERIC SECRET
#         else:
#             result.update({
#                 "issue_type": "Sensitive Data Exposure",
#                 "severity": "MEDIUM",
#                 "dora_pillars": [
#                     "ICT Risk Management"
#                 ],
#                 "impact": "Potential leakage of sensitive information",
#                 "remediation": "Remove secrets from codebase"
#             })

#         # 🔥 RESILIENCE TESTING (always attach for scans)
#         result["dora_pillars"].append("Digital Operational Resilience Testing")

#         # 🔥 OVERSIGHT (optional logic)
#         result["dora_pillars"].append("Oversight of Critical Third-Party Providers")

#         mapped_results.append(result)

#     return mapped_results



def map_gitleaks_to_dora(findings):
    mapped_results = []

    for finding in findings:
        rule_id = finding.get("RuleID", "").lower()

        result = {
            "issue_type": "Unknown",
            "severity": "MEDIUM",
            "primary_pillar": "ICT Risk Management",
            "secondary_pillar": None,
            "impact": "",
            "remediation": ""
        }

        # 🔥 PRIVATE KEY
        if "private-key" in rule_id:
            result.update({
                "issue_type": "Cryptographic Key Exposure",
                "severity": "CRITICAL",
                "primary_pillar": "ICT Risk Management",
                "secondary_pillar": "ICT-Related Incidents",
                "impact": "Severe compromise of encryption and authentication systems",
                "remediation": "Revoke and rotate exposed private keys immediately"
            })

        # 🔥 AWS / CLOUD
        elif "aws" in rule_id:
            result.update({
                "issue_type": "Cloud Credential Exposure",
                "severity": "HIGH",
                "primary_pillar": "ICT Third-Party Risk",
                "secondary_pillar": "ICT-Related Incidents",
                "impact": "Unauthorized access to cloud infrastructure",
                "remediation": "Rotate credentials and audit access logs"
            })

        # 🔥 GENERIC
        else:
            result.update({
                "issue_type": "Sensitive Data Exposure",
                "severity": "MEDIUM",
                "primary_pillar": "ICT Risk Management",
                "secondary_pillar": None,
                "impact": "Potential leakage of sensitive information",
                "remediation": "Remove secrets from codebase"
            })

        mapped_results.append(result)

    return mapped_results