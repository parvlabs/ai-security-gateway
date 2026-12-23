# Contributing to AI Security Gateway

Thank you for contributing to **AI Security Gateway (AI-WAF)**!

## Local Development Setup

```bash
git clone https://github.com/parvlabs/ai-security-gateway.git
cd ai-security-gateway
python -m pip install -r requirements.txt
cp .env.example .env
```

Run the gateway locally:

```bash
python -m uvicorn app.main:app --host 0.0.0.0 --port 8008 --reload
```

## Verification Before Opening a PR

All pull requests must pass the full verification suite:

```bash
python -m tests.run_all_checkpoints
python -m tests.test_advanced_features
python -m tests.test_all_new_features
python -m tests.test_admin_endpoints
```

## Adding Threat Signatures or Policies

- **Regex Signatures**: Add new compiled patterns to `app/security/signatures.py` with a descriptive ID, category, confidence score, and description.
- **Policy Rules**: Update `config/policies.yaml` and verify dry-run behavior before enabling `block`.
- **Tool Allowlist**: Register new agent tools with strict JSON schemas in `config/tools.yaml`.
