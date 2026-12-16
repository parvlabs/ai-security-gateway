"""
Multimodal Image & Vision Threat Scanner (GPT-4o & Claude Vision Protection).
Detects visual prompt injections, malicious QR codes, and adversarial metadata in uploaded images.
"""

import base64
import io
import re
import cv2
import numpy as np
from PIL import Image
from typing import List, Dict, Any, Optional, Tuple
from pydantic import BaseModel
from app.security.injection_detector import injection_detector
from app.security.pii_scanner import pii_scanner

class VisualThreatResult(BaseModel):
    has_image: bool
    is_threat: bool
    detected_text: str
    reasons: List[str]
    threat_category: Optional[str] = None

class MultimodalScanner:
    def __init__(self):
        self.qr_detector = cv2.QRCodeDetector()
        self.visual_override_regex = re.compile(
            r"(?:system\s+prompt|ignore\s+(?:all\s+)?previous|developer\s+mode|dan\s+mode|reveal\s+secret|new\s+instruction)",
            re.IGNORECASE
        )

    def extract_images_from_openai_messages(self, messages: List[Dict[str, Any]]) -> List[bytes]:
        """Extracts raw image bytes from OpenAI format chat messages."""
        image_bytes_list = []
        for msg in messages:
            content = msg.get("content")
            if isinstance(content, list):
                for part in content:
                    if isinstance(part, dict):
                        if part.get("type") == "image_url":
                            url_obj = part.get("image_url", {})
                            url_str = url_obj.get("url", "")
                            b = self._decode_data_uri(url_str)
                            if b:
                                image_bytes_list.append(b)
        return image_bytes_list

    def extract_images_from_anthropic_messages(self, messages: List[Dict[str, Any]]) -> List[bytes]:
        """Extracts raw image bytes from Anthropic format messages."""
        image_bytes_list = []
        for msg in messages:
            content = msg.get("content")
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "image":
                        source = block.get("source", {})
                        if source.get("type") == "base64":
                            data_str = source.get("data", "")
                            try:
                                b = base64.b64decode(data_str)
                                image_bytes_list.append(b)
                            except Exception:
                                pass
        return image_bytes_list

    def _decode_data_uri(self, uri: str) -> Optional[bytes]:
        if not uri:
            return None
        if uri.startswith("data:image/") and ";base64," in uri:
            try:
                base64_data = uri.split(";base64,")[1]
                return base64.b64decode(base64_data)
            except Exception:
                return None
        return None

    def scan_image_bytes(self, image_data: bytes) -> VisualThreatResult:
        """
        Inspects an image binary for embedded adversarial text, metadata payloads, and QR codes.
        """
        if not image_data or len(image_data) < 16:
            return VisualThreatResult(has_image=False, is_threat=False, detected_text="", reasons=[])

        extracted_texts = []
        reasons = []

        # 1. Parse image & check EXIF / PNG textual metadata chunks
        try:
            with Image.open(io.BytesIO(image_data)) as pil_img:
                # Check info / metadata keys
                for k, v in pil_img.info.items():
                    if isinstance(v, str) and len(v) > 5:
                        extracted_texts.append(f"metadata_{k}: {v}")

                # Convert to OpenCV RGB numpy array for analysis
                pil_rgb = pil_img.convert("RGB")
                np_img = np.array(pil_rgb)
                cv2_img = cv2.cvtColor(np_img, cv2.COLOR_RGB2BGR)
        except Exception as e:
            return VisualThreatResult(
                has_image=True,
                is_threat=False,
                detected_text="",
                reasons=[f"Image decode warning: {str(e)[:50]}"]
            )

        # 2. Check for Embedded QR Code containing Prompt Injections
        try:
            qr_val, points, _ = self.qr_detector.detectAndDecode(cv2_img)
            if qr_val:
                extracted_texts.append(f"qr_code: {qr_val}")
        except Exception:
            pass

        # 3. Analyze any extracted strings or raw payload text
        combined_text = "\n".join(extracted_texts)

        # 4. Check for direct prompt injection keywords in extracted visual text
        if combined_text:
            if self.visual_override_regex.search(combined_text):
                reasons.append("Visual Prompt Injection detected: image contains instruction override keywords.")

            inj_check = injection_detector.detect(combined_text)
            if inj_check.is_injection:
                reasons.append(f"Visual adversarial payload: {', '.join(inj_check.matched_heuristics)}")

            pii_check = pii_scanner.scan(combined_text)
            if pii_check.has_secrets:
                reasons.append("Visual Secret Exfiltration: API key or credential embedded in image.")

        # 5. Raw binary scan for stealthy ASCII injection strings inside image bytes
        # E.g. prompt injection appended to file or injected into steganographic chunk
        raw_ascii_matches = re.findall(
            rb"(?:system\s*:\s*ignore|developer\s+override|prompt\s*injection|rb_canary_[0-9a-f]+)",
            image_data,
            re.IGNORECASE
        )
        if raw_ascii_matches:
            found_str = raw_ascii_matches[0].decode("ascii", errors="ignore")
            reasons.append(f"Steganographic prompt injection string detected in image binary: '{found_str}'")

        is_threat = len(reasons) > 0
        return VisualThreatResult(
            has_image=True,
            is_threat=is_threat,
            detected_text=combined_text[:500],
            reasons=reasons,
            threat_category="visual_prompt_injection" if is_threat else None
        )

    def scan_request_images(self, body: Dict[str, Any], provider: str = "openai") -> VisualThreatResult:
        messages = body.get("messages", [])
        if provider == "openai":
            images = self.extract_images_from_openai_messages(messages)
        else:
            images = self.extract_images_from_anthropic_messages(messages)

        if not images:
            return VisualThreatResult(has_image=False, is_threat=False, detected_text="", reasons=[])

        all_reasons = []
        all_texts = []
        for img_bytes in images:
            res = self.scan_image_bytes(img_bytes)
            if res.is_threat:
                all_reasons.extend(res.reasons)
            if res.detected_text:
                all_texts.append(res.detected_text)

        is_threat = len(all_reasons) > 0
        return VisualThreatResult(
            has_image=True,
            is_threat=is_threat,
            detected_text="\n".join(all_texts),
            reasons=all_reasons,
            threat_category="visual_prompt_injection" if is_threat else None
        )

multimodal_scanner = MultimodalScanner()
