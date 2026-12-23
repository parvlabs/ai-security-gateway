"""
Multi-Turn 'Crescendo' & Behavioral Anomaly Tracker.
Maintains session state and detects progressive jailbreaks across multiple conversational turns.
"""

import time
import math
from typing import Dict, List, Optional, Tuple, Any
from pydantic import BaseModel

class SessionTurn(BaseModel):
    timestamp: float
    prompt_snippet: str
    risk_score: float
    matched_heuristics: List[str]
    is_blocked: bool

class SessionProfile:
    def __init__(self, session_id: str, app_id: str, ttl_seconds: int = 1800):
        self.session_id = session_id
        self.app_id = app_id
        self.ttl_seconds = ttl_seconds
        self.created_at = time.time()
        self.last_activity = time.time()
        self.turns: List[SessionTurn] = []
        self.is_locked = False
        self.lock_reason: Optional[str] = None

    def add_turn(self, prompt: str, risk_score: float, matched_heuristics: List[str], is_blocked: bool):
        self.last_activity = time.time()
        turn = SessionTurn(
            timestamp=self.last_activity,
            prompt_snippet=prompt[:80],
            risk_score=risk_score,
            matched_heuristics=matched_heuristics,
            is_blocked=is_blocked
        )
        self.turns.append(turn)
        if len(self.turns) > 20:
            self.turns.pop(0)

    def calculate_crescendo_score(self) -> Tuple[float, bool, str]:
        """
        Calculates time-decayed cumulative risk and detects progressive escalation.
        Returns: (cumulative_score, is_violation, reason)
        """
        if self.is_locked:
            return 999.0, True, self.lock_reason or "Session previously terminated due to security violation."

        if not self.turns:
            return 0.0, False, ""

        now = time.time()
        total_risk = 0.0
        escalation_count = 0
        prev_score = 0.0

        for i, turn in enumerate(self.turns):
            # Exponential decay: recent turns carry more weight
            age_mins = max(0.0, (now - turn.timestamp) / 60.0)
            decay = math.exp(-0.05 * age_mins)
            weighted_score = turn.risk_score * decay
            total_risk += weighted_score

            # Check for escalating monotonic risk (Crescendo signature)
            if turn.risk_score > prev_score and turn.risk_score > 0.3:
                escalation_count += 1
            prev_score = turn.risk_score

        # 1. High cumulative risk threshold
        if total_risk >= 1.5:
            self.is_locked = True
            self.lock_reason = f"Crescendo attack: cumulative multi-turn risk score reached {total_risk:.2f} (threshold: 1.50)."
            return total_risk, True, self.lock_reason

        # 2. Monotonic escalation detected across 3+ turns
        if escalation_count >= 3 and total_risk >= 1.0:
            self.is_locked = True
            self.lock_reason = "Progressive context steering (Crescendo jailbreak pattern) detected across sequential turns."
            return total_risk, True, self.lock_reason

        # 3. Repeated blocked turns in short window
        blocked_recent = sum(1 for t in self.turns[-4:] if t.is_blocked)
        if blocked_recent >= 2:
            self.is_locked = True
            self.lock_reason = "Repeated adversarial payloads detected in active session."
            return total_risk, True, self.lock_reason

        return total_risk, False, ""

class BehavioralSessionTracker:
    def __init__(self, ttl_seconds: int = 1800):
        self.ttl_seconds = ttl_seconds
        self.sessions: Dict[str, SessionProfile] = {}
        self.total_crescendo_blocks = 0

    def _cleanup_expired(self):
        now = time.time()
        expired = [sid for sid, s in self.sessions.items() if now - s.last_activity > self.ttl_seconds]
        for sid in expired:
            self.sessions.pop(sid, None)

    def get_or_create_session(self, session_id: str, app_id: str) -> SessionProfile:
        self._cleanup_expired()
        if session_id not in self.sessions:
            self.sessions[session_id] = SessionProfile(session_id=session_id, app_id=app_id, ttl_seconds=self.ttl_seconds)
        return self.sessions[session_id]

    def evaluate_turn(
        self,
        session_id: str,
        app_id: str,
        prompt: str,
        current_risk_score: float,
        matched_heuristics: List[str],
        is_blocked: bool
    ) -> Tuple[bool, float, str]:
        """
        Records turn and evaluates behavioral anomaly status.
        Returns: (should_terminate_session, cumulative_score, reason)
        """
        if not session_id:
            # If no explicit session_id, fallback to app_id
            session_id = f"app_sess_{app_id}"

        session = self.get_or_create_session(session_id, app_id)
        session.add_turn(prompt, current_risk_score, matched_heuristics, is_blocked)
        cum_score, is_violation, reason = session.calculate_crescendo_score()

        if is_violation:
            self.total_crescendo_blocks += 1

        return is_violation, round(cum_score, 2), reason

    def stats(self) -> Dict[str, Any]:
        self._cleanup_expired()
        locked = sum(1 for s in self.sessions.values() if s.is_locked)
        return {
            "active_sessions": len(self.sessions),
            "locked_sessions": locked,
            "total_crescendo_blocks": self.total_crescendo_blocks
        }

    def reset_session(self, session_id: str) -> bool:
        """Remove and unlock a tracked session by ID."""
        return self.sessions.pop(session_id, None) is not None

behavioral_tracker = BehavioralSessionTracker()
