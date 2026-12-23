"""
Multi-Tenant Workspace RBAC & Dynamic Token Cost Budgeting Engine.
Enforces per-workspace model permissions, role-based access control, and hard monthly USD spend caps.
"""

import time
from typing import Dict, Any, List, Optional, Tuple
from pydantic import BaseModel

class TenantWorkspace(BaseModel):
    tenant_id: str
    name: str
    monthly_budget_usd: float
    current_spend_usd: float = 0.0
    allowed_models: List[str]
    enforced_policy_tier: str  # "strict", "balanced", "audit_only"
    is_active: bool = True
    created_at: float = 0.0

class TenantKeyBinding(BaseModel):
    api_key: str
    tenant_id: str
    role: str  # "admin", "developer", "viewer"
    app_name: str
    rpm_limit: int = 60
    tpm_limit: int = 100000

class TenantManager:
    def __init__(self):
        self.workspaces: Dict[str, TenantWorkspace] = {}
        self.key_bindings: Dict[str, TenantKeyBinding] = {}
        self._initialize_defaults()

    def _initialize_defaults(self):
        now = time.time()
        # Seed 3 Default Workspaces
        self.workspaces["ws-engineering"] = TenantWorkspace(
            tenant_id="ws-engineering",
            name="Engineering Team",
            monthly_budget_usd=500.0,
            current_spend_usd=12.45,
            allowed_models=["gpt-4o", "gpt-4o-mini", "claude-3-5-sonnet-20241022"],
            enforced_policy_tier="strict",
            created_at=now
        )
        self.workspaces["ws-support"] = TenantWorkspace(
            tenant_id="ws-support",
            name="Customer Support",
            monthly_budget_usd=100.0,
            current_spend_usd=3.20,
            allowed_models=["gpt-4o", "gpt-4o-mini"],
            enforced_policy_tier="strict",
            created_at=now
        )
        self.workspaces["ws-sandbox"] = TenantWorkspace(
            tenant_id="ws-sandbox",
            name="Dev Sandbox",
            monthly_budget_usd=25.0,
            current_spend_usd=1.20,
            allowed_models=["gpt-4o", "gpt-4o-mini"],
            enforced_policy_tier="balanced",
            created_at=now
        )

        # Bind existing demo keys to workspaces
        self.key_bindings["asg_live_default_key_12345"] = TenantKeyBinding(
            api_key="asg_live_default_key_12345",
            tenant_id="ws-engineering",
            role="admin",
            app_name="Production App",
            rpm_limit=120,
            tpm_limit=200000
        )
        self.key_bindings["asg_live_test_key_67890"] = TenantKeyBinding(
            api_key="asg_live_test_key_67890",
            tenant_id="ws-support",
            role="developer",
            app_name="Support Bot",
            rpm_limit=60,
            tpm_limit=50000
        )
        self.key_bindings["asg_live_agent_key_abcde"] = TenantKeyBinding(
            api_key="asg_live_agent_key_abcde",
            tenant_id="ws-sandbox",
            role="developer",
            app_name="Autonomous Agent",
            rpm_limit=30,
            tpm_limit=30000
        )

    def get_tenant_for_key(self, api_key: str) -> Tuple[Optional[TenantWorkspace], Optional[TenantKeyBinding]]:
        binding = self.key_bindings.get(api_key)
        if not binding:
            return None, None
        workspace = self.workspaces.get(binding.tenant_id)
        return workspace, binding

    def check_access_and_budget(self, api_key: str, requested_model: str) -> Tuple[bool, str, Optional[TenantWorkspace]]:
        """
        Validates model permission and enforces monthly spend caps.
        Returns: (is_allowed: bool, rejection_reason: str, workspace)
        """
        workspace, binding = self.get_tenant_for_key(api_key)
        if not workspace or not binding:
            # Fallback for unmapped custom keys
            return True, "", None

        if not workspace.is_active:
            return False, f"Workspace '{workspace.name}' is deactivated by administrator.", workspace

        # 1. Model permission RBAC check
        if requested_model not in workspace.allowed_models:
            return False, f"Model '{requested_model}' is not permitted for workspace '{workspace.name}'. Allowed: {', '.join(workspace.allowed_models)}", workspace

        # 2. Hard Monthly Budget Spend Cap check
        if workspace.current_spend_usd >= workspace.monthly_budget_usd:
            return False, (
                f"Monthly budget cap exceeded (${workspace.monthly_budget_usd:.2f}) for workspace '{workspace.name}'. "
                f"Current spend: ${workspace.current_spend_usd:.2f}. Traffic halted."
            ), workspace

        return True, "", workspace

    def record_usage(self, tenant_id: str, tokens_used: int, is_input: bool = True):
        workspace = self.workspaces.get(tenant_id)
        if not workspace:
            return
        # Standard blending rate: ~$5.00 per 1M tokens
        cost = (tokens_used / 1_000_000.0) * (5.0 if is_input else 15.0)
        workspace.current_spend_usd += cost

    def list_workspaces(self) -> List[Dict[str, Any]]:
        results = []
        for ws in self.workspaces.values():
            pct = (ws.current_spend_usd / ws.monthly_budget_usd * 100.0) if ws.monthly_budget_usd > 0 else 0.0
            results.append({
                "tenant_id": ws.tenant_id,
                "name": ws.name,
                "monthly_budget_usd": round(ws.monthly_budget_usd, 2),
                "current_spend_usd": round(ws.current_spend_usd, 2),
                "budget_used_pct": round(pct, 1),
                "allowed_models": ws.allowed_models,
                "enforced_policy_tier": ws.enforced_policy_tier,
                "is_active": ws.is_active,
                "status": "budget_exceeded" if pct >= 100.0 else ("warning_80_pct" if pct >= 80.0 else "healthy")
            })
        return results

    def reset_spend(self, tenant_id: str) -> bool:
        """Reset current monthly spend for a workspace (e.g. new billing cycle)."""
        ws = self.workspaces.get(tenant_id)
        if not ws:
            return False
        ws.current_spend_usd = 0.0
        return True

tenant_manager = TenantManager()
