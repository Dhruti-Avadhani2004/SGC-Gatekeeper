def aggregate_risks(mapped_results):
    aggregated = {}

    for item in mapped_results:
        key = item["issue_type"]

        if key not in aggregated:
            aggregated[key] = {
                "issue_type": item["issue_type"],
                "severity": item["severity"],
                "primary_pillar": item["primary_pillar"],
                "secondary_pillar": item["secondary_pillar"],
                "count": 0,
                "impact": item["impact"],
                "remediation": item["remediation"]
            }

        aggregated[key]["count"] += 1

    return list(aggregated.values())