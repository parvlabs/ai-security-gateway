# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` (`main`) | Yes |

## Reporting a Vulnerability

If you discover a security bypass, prompt injection evasion vector, or vulnerability in **AI Security Gateway (AI-WAF)**:

1. **Do not** open a public GitHub issue with exploit details for unpatched vulnerabilities.
2. Open a private security advisory on GitHub or contact the maintainer directly.
3. Include a minimal reproduction payload, expected vs. actual gateway decision, and affected module (e.g., `injection_detector`, `pii_scanner`, `tool_firewall`, `multimodal_scanner`).

We aim to acknowledge reports within 48 hours and ship a signature or guardrail patch promptly.
