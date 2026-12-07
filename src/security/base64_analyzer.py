"""Reusable Base64 C2 indicator detector, safe decoder, and forensic analyzer."""

from __future__ import annotations

import base64
import binascii
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from config.settings import RESULTS_DIR

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

ENCODING_VS_ENCRYPTION_EXPLANATION = (
    "Base64 is a reversible binary-to-text encoding scheme (RFC 4648) that uses a fixed "
    "64-character alphabet and requires NO secret key. Anyone who observes the encoded string "
    "'dXBkYXRlLmRhcmtsZWFmLWMyLm5ldA==' can trivially decode it back to 'update.darkleaf-c2.net'. "
    "In contrast, encryption transforms plaintext into ciphertext using a cryptographic algorithm "
    "and a secret key, providing confidentiality against unauthorized observers."
)


def detect_base64_candidates(text: str) -> List[str]:
    """Find Base64-like token candidates in arbitrary text."""
    if not isinstance(text, str) or not text:
        return []
    return [m for m in BASE64_CANDIDATE_RE.findall(text) if len(m) % 4 == 0]


def is_valid_domain(value: str) -> bool:
    """Validate whether a decoded string is a syntactically valid DNS domain."""
    return bool(isinstance(value, str) and DOMAIN_RE.match(value.strip()))


def safe_decode_base64(
    encoded: str,
    evidence_reference: Optional[str] = None,
) -> Dict[str, Any]:
    """Safely decode a Base64 string, validate output, and preserve original & evidence ref."""
    if not isinstance(encoded, str) or not encoded.strip():
        return {
            "valid": False,
            "original_encoded": encoded,
            "decoded_value": None,
            "is_valid_domain": False,
            "evidence_reference": evidence_reference,
            "error": "Empty or non-string input",
        }

    cleaned = encoded.strip()
    if len(cleaned) % 4 != 0:
        return {
            "valid": False,
            "original_encoded": encoded,
            "decoded_value": None,
            "is_valid_domain": False,
            "evidence_reference": evidence_reference,
            "error": "Invalid Base64 length (not divisible by 4)",
        }

    try:
        raw_bytes = base64.b64decode(cleaned, validate=True)
        decoded_text = raw_bytes.decode("utf-8")
        return {
            "valid": True,
            "original_encoded": encoded,
            "decoded_value": decoded_text,
            "is_valid_domain": is_valid_domain(decoded_text),
            "evidence_reference": evidence_reference,
            "error": None,
        }
    except (binascii.Error, UnicodeDecodeError) as exc:
        return {
            "valid": False,
            "original_encoded": encoded,
            "decoded_value": None,
            "is_valid_domain": False,
            "evidence_reference": evidence_reference,
            "error": str(exc),
        }


def analyze_c2_base64_evidence(
    encoded_value: str = "dXBkYXRlLmRhcmtsZWFmLWMyLm5ldA==",
    http_header: str = "X-Update",
    c2_ip: str = "45.77.201.9",
    evidence_reference: str = "evidence_network.pcap Packets #33-#62",
    output_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Analyze the Operation DarkLeaf Base64 C2 header and write JSON/TXT reports."""
    decoded_res = safe_decode_base64(encoded_value, evidence_reference=evidence_reference)
    report: Dict[str, Any] = {
        "evidence_reference": evidence_reference,
        "http_header": http_header,
        "associated_c2_ip": c2_ip,
        "decoding_result": decoded_res,
        "obfuscation_technique": (
            "HTTP header steganography / Base64 obfuscation: the beacon request uses a decoy "
            "Host header ('cdn-mirror.example') while embedding the real C2 domain in a custom "
            f"'{http_header}' header encoded with standard Base64."
        ),
        "encoding_vs_encryption": ENCODING_VS_ENCRYPTION_EXPLANATION,
    }

    target_dir = output_dir or RESULTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "base64_analysis.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )

    txt_lines = [
        "OPERATION DARKLEAF — BASE64 C2 OBFUSCATION ANALYSIS",
        "=" * 60,
        f"Evidence Reference : {evidence_reference}",
        f"HTTP Header        : {http_header}",
        f"Associated C2 IP   : {c2_ip}",
        f"Encoded Value      : {decoded_res['original_encoded']}",
        f"Decoded Value      : {decoded_res['decoded_value']}",
        f"Valid Domain       : {decoded_res['is_valid_domain']}",
        "",
        "[Obfuscation Technique]",
        f"  {report['obfuscation_technique']}",
        "",
        "[Why Encoding Is Not Encryption]",
        f"  {ENCODING_VS_ENCRYPTION_EXPLANATION}",
    ]
    (target_dir / "base64_analysis.txt").write_text(
        "\n".join(txt_lines) + "\n", encoding="utf-8"
    )

    return report
