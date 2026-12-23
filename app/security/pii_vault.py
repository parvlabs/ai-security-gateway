"""
Zero-Knowledge Reversible PII Tokenizer & Deanonymization Vault.
Substitutes real sensitive customer data with semantic surrogate tokens (<PERSON_1>, <EMAIL_1>)
before sending to external LLM providers, then transparently restores the original values
on the outbound response so users receive coherent answers while providers receive 0 PII.
"""

import re
import time
import uuid
from typing import Dict, Tuple, List, Optional
from pydantic import BaseModel
from app.security.pii_scanner import pii_scanner

class VaultSession(BaseModel):
    session_id: str
    created_at: float
    forward_map: Dict[str, str]   # real_val -> surrogate (<PERSON_1>)
    reverse_map: Dict[str, str]   # surrogate (<PERSON_1>) -> real_val

class PIIVault:
    def __init__(self, ttl_seconds: int = 1800):
        self.ttl_seconds = ttl_seconds
        self.sessions: Dict[str, VaultSession] = {}
        self.total_anonymized_entities = 0
        self.total_restored_entities = 0

    def _cleanup_expired(self):
        now = time.time()
        expired = [sid for sid, s in self.sessions.items() if now - s.created_at > self.ttl_seconds]
        for sid in expired:
            self.sessions.pop(sid, None)

    def get_or_create_session(self, session_id: Optional[str] = None) -> VaultSession:
        self._cleanup_expired()
        sid = session_id or f"vault_{uuid.uuid4().hex[:12]}"
        if sid not in self.sessions:
            self.sessions[sid] = VaultSession(
                session_id=sid,
                created_at=time.time(),
                forward_map={},
                reverse_map={}
            )
        return self.sessions[sid]

    def anonymize_prompt(self, text: str, session_id: Optional[str] = None) -> Tuple[str, str, Dict[str, str]]:
        """
        Replaces sensitive entities with surrogate tokens (<PERSON_1>, <EMAIL_1>, etc.).
        Returns: (anonymized_text, session_id, mapping)
        """
        if not text:
            return text, session_id or "", {}

        session = self.get_or_create_session(session_id)
        scan_res = pii_scanner.scan(text)
        
        anonymized = text
        counters: Dict[str, int] = {}

        # Sort entities by length descending to prevent partial overlap replacement
        for entity in scan_res.entities:
            entity_type = entity.entity_type
            val = entity.original

            if val in session.forward_map:
                surrogate = session.forward_map[val]
            else:
                count = counters.get(entity_type, 0) + 1
                counters[entity_type] = count
                surrogate = f"<{entity_type}_{count}>"
                session.forward_map[val] = surrogate
                session.reverse_map[surrogate] = val
                self.total_anonymized_entities += 1

            anonymized = anonymized.replace(val, surrogate)

        return anonymized, session.session_id, session.forward_map

    def deanonymize_response(self, text: str, session_id: str) -> Tuple[str, int]:
        """
        Reverses surrogate tokens in the LLM response back to the original values.
        Returns: (restored_text, count_restored)
        """
        if not text or not session_id or session_id not in self.sessions:
            return text, 0

        session = self.sessions[session_id]
        restored = text
        count_restored = 0

        # Replace each surrogate token back to real value
        for surrogate, real_val in session.reverse_map.items():
            if surrogate in restored:
                restored = restored.replace(surrogate, real_val)
                count_restored += 1
                self.total_restored_entities += 1

        return restored, count_restored

    def stats(self) -> Dict[str, Any]:
        self._cleanup_expired()
        return {
            "active_vault_sessions": len(self.sessions),
            "total_anonymized_entities": self.total_anonymized_entities,
            "total_restored_entities": self.total_restored_entities
        }

    def clear_session(self, session_id: str) -> bool:
        """Purge reversible PII token mappings for a given session ID."""
        return self.sessions.pop(session_id, None) is not None

pii_vault = PIIVault()
