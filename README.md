# SGC Gatekeeper

![gif](assets/sgc-gif.gif)

![vid](assets/sgc-vid.mp4)

# SGC Gatekeeper

## Overview

SGC Gatekeeper is a Secure Code Governance platform that automates repository security assessments by integrating Static Application Security Testing (SAST), Software Composition Analysis (SCA), and Secrets Detection into a unified dashboard.

The platform accepts a Git repository URL, clones the target repository, executes multiple security scanning tools, aggregates findings, and presents actionable security insights through an interactive user interface.

---

## Features

* Repository cloning from a user-provided Git URL
* Static Application Security Testing (SAST) using Semgrep
* Software Composition Analysis (SCA) using Trivy
* Secrets Detection using Gitleaks
* Centralized vulnerability and compliance reporting
* Risk aggregation and prioritization
* Interactive dashboard for visualization of findings

---

## Security Scanning Pipeline

1. User submits a Git repository URL.
2. Repository is cloned into a temporary analysis environment.
3. Gitleaks scans the repository for exposed secrets and credentials.
4. Trivy performs dependency and package vulnerability analysis.
5. Semgrep conducts static code analysis to identify insecure coding patterns.
6. Findings are aggregated and normalized.
7. Results are displayed through the dashboard for review and remediation.

---

### Security Tools

* Semgrep (SAST)
* Trivy (SCA)
* Gitleaks (Secrets Detection)


---

## Project Structure

```text
SGC_Gatekeeper/
├── sgc-dashboard/        # Frontend Dashboard
├── sgc-gatekeeper/       # Backend API and Scanning Engine
├── README.md
└── .gitignore
```

---

## Demo

Full implementation video: [Video Link Here](https://youtu.be/qTXuZEjQkrs)

---

## Future Enhancements

* OWASP ZAP integration for Dynamic Application Security Testing (DAST)
* CI/CD pipeline integration
* AI-assisted remediation recommendations
* Compliance mapping (NIST, ISO 27001, CIS Controls)
* Multi-repository scanning support
* PDF report generation

---

## Disclaimer

This project was developed for educational and security research purposes. Users should ensure they have authorization before scanning repositories that they do not own.
