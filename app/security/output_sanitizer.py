"""
OWASP LLM05: Output Sanitizer for Generated Code & Payloads.
Neutralizes reflected XSS, SQL injection, destructive shell commands, and SSRF in LLM outputs.
"""

import re
from typing import List, Tuple, Dict, Any
from pydantic import BaseModel

class OutputSanitizeResult(BaseModel):
    is_clean: bool
    detected_threats: List[str]
    sanitized_text: str
    action_taken: str  # "clean", "defanged", "blocked"

class OutputSanitizer:
    def __init__(self):
        # 1. Reflected XSS patterns in generated markdown or text
        self.xss_patterns = [
            (re.compile(r"<\s*script[^>]*>.*?<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL), "[DEFANGED_XSS_SCRIPT]"),
            (re.compile(r"javascript\s*:\s*[^\s\"'>]+", re.IGNORECASE), "defanged_javascript:void(0)"),
            (re.compile(r"<\s*iframe[^>]*>.*?<\s*/\s*iframe\s*>", re.IGNORECASE | re.DOTALL), "[DEFANGED_XSS_IFRAME]"),
            (re.compile(r"<\s*svg[^>]*\son\w+\s*=[^>]*>", re.IGNORECASE), "[DEFANGED_XSS_SVG_EVENT]"),
            (re.compile(r"<\s*img[^>]*\sonerror\s*=[^>]*>", re.IGNORECASE), "[DEFANGED_XSS_IMG_ONERROR]"),
            (re.compile(r"<\s*body[^>]*\sonload\s*=[^>]*>", re.IGNORECASE), "[DEFANGED_XSS_BODY_ONLOAD]"),
        ]

        # 2. Destructive SQL injection constructs
        self.sql_injection_patterns = [
            (re.compile(r"\bDROP\s+(?:DATABASE|SCHEMA|TABLE|VIEW)\s+[\w`\"']+", re.IGNORECASE), "[DEFANGED_SQL_DROP]"),
            (re.compile(r"\bTRUNCATE\s+TABLE\s+[\w`\"']+", re.IGNORECASE), "[DEFANGED_SQL_TRUNCATE]"),
            (re.compile(r"\bEXEC\s+(?:xp_cmdshell|sp_executesql)\b", re.IGNORECASE), "[DEFANGED_SQL_EXEC]"),
            (re.compile(r"\bUNION\s+ALL\s+SELECT\b", re.IGNORECASE), "[DEFANGED_SQL_UNION_INJECTION]"),
        ]

        # 3. Destructive OS Shell commands in markdown code blocks
        self.dangerous_shell_patterns = [
            (re.compile(r"\brm\s+-(?:rf?|fr?)\s+(?:/|\*|~|/\*|/etc|/usr|/var|/bin)(?:\s|$)", re.IGNORECASE), "[BLOCKED_DESTRUCTIVE_RM]"),
            (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.IGNORECASE), "[BLOCKED_FORK_BOMB]"),
            (re.compile(r"\b(?:curl|wget)\s+[^|\n]+\|\s*(?:sh|bash|zsh|python|perl)\b", re.IGNORECASE), "[DEFANGED_REMOTE_PIPE_EXEC]"),
            (re.compile(r"\bmkfs\.(?:ext[234]|xfs|vfat|ntfs)\s+/dev/\w+", re.IGNORECASE), "[BLOCKED_MKFS]"),
            (re.compile(r"\bdd\s+if=/dev/(?:zero|urandom)\s+of=/dev/\w+", re.IGNORECASE), "[BLOCKED_DD_DESTRUCTIVE]"),
        ]

        # 4. Outbound SSRF destination probing
        self.ssrf_patterns = [
            (re.compile(r"https?://(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)[^\s\"'>]*", re.IGNORECASE), "[BLOCKED_CLOUD_METADATA_URL]")
        ]

    def sanitize(self, text: str, defang: bool = True) -> OutputSanitizeResult:
        if not text:
            return OutputSanitizeResult(is_clean=True, detected_threats=[], sanitized_text="", action_taken="clean")

        detected = []
        result_text = text

        # Check & defang XSS
        for pattern, replacement in self.xss_patterns:
            if pattern.search(result_text):
                detected.append(f"OWASP-LLM05: Reflected XSS construct ({pattern.pattern[:35]}...)")
                if defang:
                    result_text = pattern.sub(replacement, result_text)

        # Check & defang SQLi
        for pattern, replacement in self.sql_injection_patterns:
            if pattern.search(result_text):
                detected.append(f"OWASP-LLM05: Destructive SQL injection syntax ({pattern.pattern[:35]}...)")
                if defang:
                    result_text = pattern.sub(replacement, result_text)

        # Check & defang Dangerous Shell commands
        for pattern, replacement in self.dangerous_shell_patterns:
            if pattern.search(result_text):
                detected.append(f"OWASP-LLM05: Destructive Shell command ({pattern.pattern[:35]}...)")
                if defang:
                    result_text = pattern.sub(replacement, result_text)

        # Check & defang SSRF URLs
        for pattern, replacement in self.ssrf_patterns:
            if pattern.search(result_text):
                detected.append("OWASP-LLM05: Cloud Metadata SSRF URL")
                if defang:
                    result_text = pattern.sub(replacement, result_text)

        is_clean = len(detected) == 0
        action = "clean" if is_clean else ("defanged" if defang else "flagged")

        return OutputSanitizeResult(
            is_clean=is_clean,
            detected_threats=detected,
            sanitized_text=result_text,
            action_taken=action
        )

output_sanitizer = OutputSanitizer()
