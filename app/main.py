import time
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Depends, Query, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.database import db
from app.proxy.openai_proxy import router as openai_router
from app.proxy.anthropic_proxy import router as anthropic_router
from app.security.policy_engine import policy_engine
from app.security.tool_firewall import tool_firewall
from app.security.compliance import compliance_service
from app.proxy.semantic_cache import semantic_cache
from app.proxy.fallback_router import fallback_router
from app.security.red_team import red_team_fuzzer
from app.security.tenant_manager import tenant_manager
from app.security.behavioral_tracker import behavioral_tracker
from app.security.pii_vault import pii_vault
from app.telemetry.metrics import metrics
from app.dashboard.html_ui import DASHBOARD_HTML

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: initialize database tables and policies
    await db.initialize()
    policy_engine.load_policies()
    tool_firewall.load_tools()
    print("[AI Security Gateway] Core proxy engine initialized successfully.")
    yield
    # Shutdown
    print("[AI Security Gateway] Shutting down.")

app = FastAPI(
    title="AI Security Gateway",
    description="Drop-in reverse proxy WAF for OpenAI and Anthropic SDK traffic",
    version="1.0.0",
    lifespan=lifespan
)

# Enable CORS for frontend clients / dashboards
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount SDK Proxy Routers
app.include_router(openai_router, tags=["OpenAI Compatible Proxy"])
app.include_router(anthropic_router, tags=["Anthropic Compatible Proxy"])

# Serve Web Dashboard
@app.get("/", response_class=HTMLResponse, tags=["Dashboard"])
@app.get("/dashboard", response_class=HTMLResponse, tags=["Dashboard"])
@app.get("/index.html", response_class=HTMLResponse, tags=["Dashboard"])
async def dashboard():
    return HTMLResponse(content=DASHBOARD_HTML)

# Gateway Health Check
@app.get("/api/health", tags=["Health"])
async def health():
    from app.security.canary_service import canary_manager
    return {
        "status": "healthy",
        "service": "ai-security-gateway",
        "version": app.version,
        "mock_upstream": settings.ENABLE_MOCK_UPSTREAM,
        "openai_configured": bool(settings.OPENAI_API_KEY),
        "anthropic_configured": bool(settings.ANTHROPIC_API_KEY),
        "policy_rules_loaded": len(policy_engine.rules),
        "active_canaries": canary_manager.active_count()
    }

# Gateway Metrics & Stats
@app.get("/api/stats", tags=["Telemetry"])
async def get_stats():
    from app.proxy.cache import gateway_cache
    stats_data = await db.get_stats()
    stats_data.update(gateway_cache.stats())
    stats_data["semantic_cache"] = semantic_cache.stats()
    stats_data["fallback_router"] = fallback_router.stats()
    stats_data["behavioral_tracker"] = behavioral_tracker.stats()
    stats_data["pii_vault"] = pii_vault.stats()
    return stats_data

# Prometheus Standard Scraping Endpoint
@app.get("/metrics", tags=["Telemetry"])
async def get_prometheus_metrics():
    return Response(content=metrics.export_metrics(), media_type="text/plain; version=0.0.4; charset=utf-8")

# Multi-Tenant Workspaces & Budgets
@app.get("/api/tenants", tags=["Multi-Tenancy"])
async def get_tenants():
    return tenant_manager.list_workspaces()

# Automated AI Red-Teaming & Penetration Fuzzer
@app.post("/api/security/fuzzer/run", tags=["Red Teaming"])
async def run_security_fuzzer():
    report = await red_team_fuzzer.run_fuzz_suite()
    return report.model_dump()

@app.get("/api/security/fuzzer/report", tags=["Red Teaming"])
async def get_security_fuzzer_report(format: str = Query("json", pattern="^(json|pdf)$")):
    report = red_team_fuzzer.last_report
    if not report:
        report = await red_team_fuzzer.run_fuzz_suite()

    if format == "pdf":
        pdf_bytes = red_team_fuzzer.generate_pdf_scorecard(report)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": "attachment; filename=executive_security_scorecard.pdf"}
        )
    return report.model_dump()

@app.get("/api/stats/semantic-cache", tags=["Telemetry"])
async def get_semantic_cache_stats():
    return semantic_cache.stats()

@app.get("/api/stats/fallback-router", tags=["Telemetry"])
async def get_fallback_router_stats():
    return fallback_router.stats()

@app.post("/api/circuits/{provider}/reset", tags=["Telemetry"])
async def reset_provider_circuit(provider: str):
    if not fallback_router.reset_circuit(provider):
        raise HTTPException(status_code=404, detail=f"Provider '{provider}' not found.")
    return {"status": "reset", "provider": provider, "state": "CLOSED"}

@app.get("/api/rate-limiter/stats", tags=["Telemetry"])
async def get_rate_limiter_stats():
    from app.security.rate_limiter import rate_limiter
    return rate_limiter.stats()

@app.delete("/api/sessions/{session_id}", tags=["Security"])
async def reset_session_state(session_id: str):
    behavioral_cleared = behavioral_tracker.reset_session(session_id)
    vault_cleared = pii_vault.clear_session(session_id)
    return {
        "status": "cleared",
        "session_id": session_id,
        "behavioral_session_removed": behavioral_cleared,
        "vault_session_removed": vault_cleared
    }

@app.post("/api/cache/clear", tags=["Telemetry"])
async def clear_caches():
    from app.proxy.cache import gateway_cache
    exact_cleared = gateway_cache.clear()
    semantic_cleared = semantic_cache.clear()
    return {
        "status": "cleared",
        "exact_entries_removed": exact_cleared,
        "semantic_entries_removed": semantic_cleared
    }

# Gateway Audit Log Feed
@app.get("/api/audit-logs", tags=["Telemetry"])
async def get_audit_logs(limit: int = 50):
    return await db.get_recent_audit_logs(limit=limit)

# Compliance Audit Export (SOC 2, HIPAA, GDPR, PCI-DSS)
@app.get("/api/compliance/export", tags=["Compliance"])
async def export_compliance_audit(format: str = Query("csv", pattern="^(csv|json)$"), limit: int = 1000):
    if format == "csv":
        csv_content = await compliance_service.export_csv(limit=limit)
        return Response(
            content=csv_content,
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=compliance_audit_trail.csv"}
        )
    else:
        json_content = await compliance_service.export_json(limit=limit)
        return JSONResponse(content=json_content)

# Tool Approvals Management (Supports POST and browser/webhook GET)
@app.get("/api/approvals", tags=["Tool Firewall"])
async def get_pending_approvals():
    return await db.get_pending_approvals()

@app.api_route("/api/approvals/{approval_id}/approve", methods=["GET", "POST"], tags=["Tool Firewall"])
@app.api_route("/api/approvals/{approval_id}/approved", methods=["GET", "POST"], tags=["Tool Firewall"])
async def approve_tool(approval_id: str):
    success = await db.resolve_tool_approval(approval_id, "approved")
    if not success:
        raise HTTPException(status_code=404, detail="Approval request not found or already resolved.")
    return {"status": "approved", "approval_id": approval_id}

@app.api_route("/api/approvals/{approval_id}/reject", methods=["GET", "POST"], tags=["Tool Firewall"])
@app.api_route("/api/approvals/{approval_id}/rejected", methods=["GET", "POST"], tags=["Tool Firewall"])
async def reject_tool(approval_id: str):
    success = await db.resolve_tool_approval(approval_id, "rejected")
    if not success:
        raise HTTPException(status_code=404, detail="Approval request not found or already resolved.")
    return {"status": "rejected", "approval_id": approval_id}

# Policy Management & Hot-Reload
@app.get("/api/policy/rules", tags=["Policy Engine"])
async def get_policy_rules():
    return {
        "rules": [r.model_dump() for r in policy_engine.rules]
    }

@app.post("/api/policy/reload", tags=["Policy Engine"])
async def reload_policies():
    policy_engine.load_policies()
    tool_firewall.load_tools()
    return {"status": "reloaded", "rules_count": len(policy_engine.rules)}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)
