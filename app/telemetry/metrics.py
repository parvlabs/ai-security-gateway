"""
Prometheus Metrics Exporter for Enterprise AI Security Gateway.
Exposes standard Prometheus scrape targets at GET /metrics for Grafana & Datadog ingestion.
"""

from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
from typing import Dict, Any

# 1. Traffic & Decisions Counter
REQUESTS_TOTAL = Counter(
    "llm_gateway_requests_total",
    "Total requests received by the gateway",
    ["provider", "model", "status_code", "policy_decision"]
)

# 2. Blocked Security Threats Counter
BLOCKED_ATTACKS_TOTAL = Counter(
    "llm_gateway_blocked_attacks_total",
    "Total attacks blocked by AI Security Gateway",
    ["threat_type", "rule_matched"]
)

# 3. Cache Hits & Savings Counter
CACHE_HITS_TOTAL = Counter(
    "llm_gateway_cache_hits_total",
    "Total cache hits served without calling upstream LLM",
    ["cache_type"]  # exact, semantic
)

TOKENS_SAVED_TOTAL = Counter(
    "llm_gateway_tokens_saved_total",
    "Estimated tokens saved via exact and semantic caching"
)

# 4. Latency Histogram
LATENCY_HISTOGRAM = Histogram(
    "llm_gateway_latency_seconds",
    "End-to-end request latency through security pipeline in seconds",
    ["provider"],
    buckets=[0.005, 0.010, 0.025, 0.050, 0.100, 0.250, 0.500, 1.0, 2.5, 5.0]
)

# 5. Multi-Tenant Budget Spend Gauge
TENANT_SPEND_USD = Gauge(
    "llm_gateway_tenant_spend_usd",
    "Total calculated spend in USD per workspace/tenant",
    ["tenant_id", "workspace_name"]
)

# 6. Active Behavioral Sessions Gauge
ACTIVE_BEHAVIORAL_SESSIONS = Gauge(
    "llm_gateway_active_behavioral_sessions",
    "Number of currently active multi-turn monitored sessions"
)

# 7. Circuit Breaker Health Gauge (0: CLOSED / Healthy, 1: HALF_OPEN, 2: OPEN / Failing)
CIRCUIT_BREAKER_STATE = Gauge(
    "llm_gateway_circuit_breaker_state",
    "Circuit breaker operational state (0=CLOSED, 1=HALF_OPEN, 2=OPEN)",
    ["provider"]
)

class MetricsCollector:
    @staticmethod
    def record_request(provider: str, model: str, status_code: int, decision: str, latency_seconds: float):
        REQUESTS_TOTAL.labels(
            provider=provider or "openai",
            model=model or "unknown",
            status_code=str(status_code),
            policy_decision=decision or "allow"
        ).inc()
        LATENCY_HISTOGRAM.labels(provider=provider or "openai").observe(latency_seconds)

    @staticmethod
    def record_attack_blocked(threat_type: str, rule: str):
        BLOCKED_ATTACKS_TOTAL.labels(
            threat_type=threat_type or "injection",
            rule_matched=rule or "default-rule"
        ).inc()

    @staticmethod
    def record_cache_hit(cache_type: str, tokens_saved: int = 40):
        CACHE_HITS_TOTAL.labels(cache_type=cache_type).inc()
        TOKENS_SAVED_TOTAL.inc(tokens_saved)

    @staticmethod
    def update_circuit_state(provider: str, state_str: str):
        # 0: CLOSED, 1: HALF_OPEN, 2: OPEN
        state_val = 0 if state_str == "CLOSED" else (1 if state_str == "HALF_OPEN" else 2)
        CIRCUIT_BREAKER_STATE.labels(provider=provider).set(state_val)

    @staticmethod
    def update_tenant_spend(tenant_id: str, workspace_name: str, spend_usd: float):
        TENANT_SPEND_USD.labels(tenant_id=tenant_id, workspace_name=workspace_name).set(round(spend_usd, 4))

    @staticmethod
    def export_metrics() -> bytes:
        return generate_latest()

metrics = MetricsCollector()
