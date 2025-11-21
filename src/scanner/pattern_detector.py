"""
Pattern-based security vulnerability detector using regular expressions.

Detects hardcoded secrets, credentials, and sensitive information patterns.
"""

import re
import sys
from pathlib import Path
from typing import Dict, List, Any

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))
from utils import mask_sensitive_data

# Security patterns with regex, severity, and descriptions
SECURITY_PATTERNS = {
    "aws_access_key": {
        "regex": r"(?:AWS_ACCESS_KEY_ID|aws_access_key_id)\s*[:=]\s*['\"]?(AKIA[0-9A-Z]{16})['\"]?",
        "severity": "CRITICAL",
        "title": "하드코딩된 AWS Access Key 탐지",
        "description": "AWS Access Key가 코드에 하드코딩되어 있습니다.",
    },
    "aws_secret_key": {
        "regex": r"(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        "severity": "CRITICAL",
        "title": "하드코딩된 AWS Secret Key 탐지",
        "description": "AWS Secret Access Key가 코드에 하드코딩되어 있습니다.",
    },
    "api_key": {
        "regex": r"(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*['\"]([a-zA-Z0-9_\-]{20,})['\"]",
        "severity": "HIGH",
        "title": "하드코딩된 API 키 탐지",
        "description": "API 키가 코드에 직접 하드코딩되어 있습니다.",
    },
    "github_token": {
        "regex": r"\b(gh[ps]_[a-zA-Z0-9]{36,})\b",
        "severity": "HIGH",
        "title": "GitHub Personal Access Token 탐지",
        "description": "GitHub 개인 액세스 토큰이 코드에 노출되어 있습니다.",
    },
    "jwt_token": {
        "regex": r"\b(eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]+)\b",
        "severity": "HIGH",
        "title": "JWT 토큰 하드코딩 탐지",
        "description": "JWT 토큰이 코드에 하드코딩되어 있습니다.",
    },
    "password": {
        "regex": r"(?:password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{4,})['\"]",
        "severity": "MEDIUM",
        "title": "하드코딩된 비밀번호 탐지",
        "description": "비밀번호가 코드에 직접 작성되어 있습니다.",
    },
    "korean_ssn": {
        "regex": r"\b(\d{6}[-]\d{7})\b",
        "severity": "MEDIUM",
        "title": "주민등록번호 패턴 탐지",
        "description": "주민등록번호 형식의 데이터가 코드에 포함되어 있습니다.",
    },
    "credit_card": {
        "regex": r"\b(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})\b",
        "severity": "MEDIUM",
        "title": "신용카드 번호 패턴 탐지",
        "description": "신용카드 번호 형식의 데이터가 발견되었습니다.",
    },
    "phone_number": {
        "regex": r"\b(0\d{1,2}[-\s]?\d{3,4}[-\s]?\d{4})\b",
        "severity": "LOW",
        "title": "전화번호 패턴 탐지",
        "description": "전화번호가 코드에 포함되어 있습니다.",
    },
    "database_url": {
        "regex": r"(?:postgresql|mysql|mongodb|redis)://([^:]+):([^@]+)@",
        "severity": "CRITICAL",
        "title": "데이터베이스 연결 문자열에 자격증명 포함",
        "description": "데이터베이스 연결 문자열에 사용자명과 비밀번호가 포함되어 있습니다.",
    },
    "private_key": {
        "regex": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        "severity": "CRITICAL",
        "title": "개인 키 하드코딩 탐지",
        "description": "암호화 개인 키가 코드에 직접 포함되어 있습니다.",
    },
}


def is_false_positive(line: str, pattern_type: str) -> bool:
    """
    Check if a detected pattern is likely a false positive.

    Args:
        line: The line of code containing the match
        pattern_type: Type of pattern detected

    Returns:
        True if likely a false positive, False otherwise
    """
    # Skip commented lines (but with lower confidence)
    if line.strip().startswith("#"):
        return True

    # Skip obvious example/test values
    test_indicators = [
        "example",
        "test",
        "dummy",
        "fake",
        "sample",
        "mock",
        "placeholder",
        "TODO",
        "FIXME",
        "xxx",
        "000",
    ]

    line_lower = line.lower()
    for indicator in test_indicators:
        if indicator in line_lower:
            return True

    # Pattern-specific false positive checks
    if pattern_type == "credit_card":
        # Common false positive: date ranges, version numbers
        if re.search(r"(19|20)\d{2}", line):  # Year pattern
            return True

    if pattern_type == "phone_number":
        # Skip if looks like a date or other numeric pattern
        if "date" in line_lower or "time" in line_lower:
            return True

    if pattern_type == "password":
        # Skip if it's just a variable name assignment (no actual password)
        if re.search(r'password\s*[:=]\s*["\']?\s*["\']?$', line):
            return True

    return False


def scan_patterns(file_path: str, code: str) -> List[Dict[str, Any]]:
    """
    Scan code for security vulnerability patterns.

    Args:
        file_path: Path to the file being scanned (for reference)
        code: Source code to scan

    Returns:
        List of vulnerability dictionaries
    """
    vulnerabilities = []
    lines = code.split("\n")

    for line_num, line in enumerate(lines, start=1):
        for pattern_name, pattern_info in SECURITY_PATTERNS.items():
            regex = pattern_info["regex"]
            matches = re.finditer(regex, line, re.IGNORECASE)

            for match in matches:
                # Check for false positives
                if is_false_positive(line, pattern_name):
                    continue

                # Extract and mask the code snippet to avoid exposing secrets
                code_snippet = line.strip()

                # Apply masking to prevent actual secrets from appearing in reports
                masked_snippet = mask_sensitive_data(code_snippet, pattern_name)

                # Truncate if still too long after masking
                if len(masked_snippet) > 100:
                    masked_snippet = masked_snippet[:97] + "..."

                vulnerability = {
                    "id": f"pattern-{pattern_name}",
                    "severity": pattern_info["severity"],
                    "title": pattern_info["title"],
                    "description": pattern_info["description"],
                    "line_number": line_num,
                    "code_snippet": masked_snippet,
                    "pattern_type": pattern_name,
                    "file_path": file_path,
                    "scanner": "pattern_detector",
                }

                vulnerabilities.append(vulnerability)

    return vulnerabilities


def get_pattern_info(pattern_type: str) -> Dict[str, str]:
    """
    Get information about a specific pattern type.

    Args:
        pattern_type: Type of security pattern

    Returns:
        Dictionary with pattern information
    """
    return SECURITY_PATTERNS.get(
        pattern_type,
        {
            "severity": "MEDIUM",
            "title": "보안 패턴 탐지",
            "description": "알 수 없는 보안 패턴이 발견되었습니다.",
        },
    )


def list_available_patterns() -> List[str]:
    """
    List all available security patterns.

    Returns:
        List of pattern names
    """
    return list(SECURITY_PATTERNS.keys())


def get_patterns_by_severity(severity: str) -> List[str]:
    """
    Get patterns filtered by severity level.

    Args:
        severity: Severity level (CRITICAL, HIGH, MEDIUM, LOW)

    Returns:
        List of pattern names with matching severity
    """
    return [
        name
        for name, info in SECURITY_PATTERNS.items()
        if info["severity"] == severity.upper()
    ]