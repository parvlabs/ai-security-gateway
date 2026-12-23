"""
Unit tests for administrative, observability, and session-control endpoints:
- GET /api/health
- POST /api/cache/clear
- GET /api/rate-limiter/stats
- POST /api/circuits/{provider}/reset
- DELETE /api/sessions/{session_id}
"""

import asyncio
import httpx
from app.main import app
from app.database import db
from app.proxy.cache import gateway_cache
from app.proxy.semantic_cache import semantic_cache
from app.proxy.fallback_router import fallback_router
from app.security.behavioral_tracker import behavioral_tracker
from app.security.pii_vault import pii_vault


async def test_admin_endpoints():
    await db.initialize()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Enriched health check
        health_res = await client.get("/api/health")
        assert health_res.status_code == 200
        h_data = health_res.json()
        assert h_data["status"] == "healthy"
        assert "version" in h_data
        assert "policy_rules_loaded" in h_data
        assert "active_canaries" in h_data
        print(f"  [PASS] /api/health verified (version={h_data['version']}, rules={h_data['policy_rules_loaded']})")

        # 2. Cache clear endpoint
        gateway_cache.set("gpt-4o", "admin_test_prompt", {"id": "test"})
        semantic_cache.store("gpt-4o", "admin_test_prompt", {"id": "test"})
        clr_res = await client.post("/api/cache/clear")
        assert clr_res.status_code == 200
        clr_data = clr_res.json()
        assert clr_data["status"] == "cleared"
        assert clr_data["exact_entries_removed"] >= 1
        assert clr_data["semantic_entries_removed"] >= 1
        print(f"  [PASS] POST /api/cache/clear verified: {clr_data}")

        # 3. Rate limiter stats endpoint
        rl_res = await client.get("/api/rate-limiter/stats")
        assert rl_res.status_code == 200
        rl_data = rl_res.json()
        assert "tracked_apps" in rl_data
        assert "total_rate_limit_blocks" in rl_data
        print(f"  [PASS] GET /api/rate-limiter/stats verified: {rl_data}")

        # 4. Circuit breaker reset endpoint
        fallback_router.record_failure("openai", "test failure 1")
        fallback_router.record_failure("openai", "test failure 2")
        fallback_router.record_failure("openai", "test failure 3")
        assert fallback_router.circuits["openai"].state == "OPEN"

        reset_res = await client.post("/api/circuits/openai/reset")
        assert reset_res.status_code == 200
        assert reset_res.json()["state"] == "CLOSED"
        assert fallback_router.circuits["openai"].state == "CLOSED"
        print("  [PASS] POST /api/circuits/openai/reset restored OPEN circuit to CLOSED")

        bad_reset = await client.post("/api/circuits/unknown_provider/reset")
        assert bad_reset.status_code == 404
        print("  [PASS] Unknown provider circuit reset returned 404")

        # 5. Session reset endpoint (behavioral + PII vault)
        sid = "admin_test_sess_99"
        behavioral_tracker.get_or_create_session(sid, "default-app")
        pii_vault.get_or_create_session(sid)
        del_res = await client.delete(f"/api/sessions/{sid}")
        assert del_res.status_code == 200
        del_data = del_res.json()
        assert del_data["behavioral_session_removed"] is True
        assert del_data["vault_session_removed"] is True
        print(f"  [PASS] DELETE /api/sessions/{sid} cleared behavioral and vault state")


if __name__ == "__main__":
    print("=== Verifying Admin & Control-Plane Endpoints ===")
    asyncio.run(test_admin_endpoints())
    print("=== ALL ADMIN ENDPOINT TESTS PASSED ===")
