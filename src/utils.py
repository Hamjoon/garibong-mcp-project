"""
Utility functions for the Security Scanner MCP server.
"""

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List

# Project root directory
PROJECT_ROOT = Path(__file__).parent.parent


def load_config() -> Dict[str, Any]:
    """
    Load configuration from mcp_config.json.

    Returns:
        Dictionary containing configuration settings
    """
    config_path = PROJECT_ROOT / "mcp_config.json"

    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        config = json.load(f)

    return config


def setup_logging(debug: bool = False) -> logging.Logger:
    """
    Set up logging based on configuration.

    Args:
        debug: If True, set logging level to DEBUG

    Returns:
        Configured logger instance
    """
    config = load_config()
    log_config = config.get("logging", {})

    # Determine log level
    if debug:
        log_level = logging.DEBUG
    else:
        log_level = getattr(logging, log_config.get("level", "INFO"))

    # Create logs directory if it doesn't exist
    log_file = log_config.get("file", "logs/mcp_server.log")
    log_path = PROJECT_ROOT / log_file
    log_path.parent.mkdir(parents=True, exist_ok=True)

    # Configure logging
    handlers = []

    # File handler
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(log_level)
    handlers.append(file_handler)

    # Console handler
    if log_config.get("console", True):
        console_handler = logging.StreamHandler()
        console_handler.setLevel(log_level)
        handlers.append(console_handler)

    # Set up formatter
    if log_config.get("json_format", False):
        formatter = logging.Formatter(
            '{"time":"%(asctime)s","level":"%(levelname)s","message":"%(message)s"}'
        )
    else:
        formatter = logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        )

    for handler in handlers:
        handler.setFormatter(formatter)

    # Create and configure logger
    logger = logging.getLogger("security-scanner-mcp")
    logger.setLevel(log_level)
    logger.handlers = []  # Clear any existing handlers

    for handler in handlers:
        logger.addHandler(handler)

    return logger


def validate_severity_threshold(threshold: str) -> bool:
    """
    Validate severity threshold value.

    Args:
        threshold: Severity threshold string

    Returns:
        True if valid, False otherwise
    """
    valid_thresholds = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    return threshold.upper() in valid_thresholds


def get_severity_order() -> Dict[str, int]:
    """
    Get severity level ordering from configuration.

    Returns:
        Dictionary mapping severity levels to numeric order
    """
    config = load_config()
    return config.get("severity", {}).get("thresholds", {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3
    })


def filter_by_severity(
    vulnerabilities: list,
    threshold: str
) -> list:
    """
    Filter vulnerabilities by severity threshold.

    Args:
        vulnerabilities: List of vulnerability dictionaries
        threshold: Minimum severity threshold

    Returns:
        Filtered list of vulnerabilities
    """
    severity_order = get_severity_order()
    threshold_value = severity_order.get(threshold.upper(), 2)

    filtered = []
    for vuln in vulnerabilities:
        vuln_severity = vuln.get("severity", "LOW").upper()
        vuln_value = severity_order.get(vuln_severity, 3)

        if vuln_value <= threshold_value:
            filtered.append(vuln)

    return filtered


def mask_sensitive_data(text: str, pattern_type: str = None) -> str:
    """
    Mask sensitive information in text while preserving context.

    This function helps prevent actual secrets from being exposed in
    scan reports by replacing sensitive values with asterisks while
    keeping enough context to identify the issue.

    Args:
        text: Text containing potentially sensitive data
        pattern_type: Optional hint about what type of pattern was detected
                     (e.g., 'aws_access_key', 'password', 'api_key')

    Returns:
        Text with sensitive parts masked

    Examples:
        >>> mask_sensitive_data('api_key = "sk-1234567890abcdef"')
        'api_key = "sk-1234****"'

        >>> mask_sensitive_data('AKIAIOSFODNN7EXAMPLE', 'aws_access_key')
        'AKIA************'
    """
    if not text:
        return text

    masked = text

    # AWS Access Key ID (AKIA... format) - show first 4 chars
    masked = re.sub(
        r'\b(AKIA)([0-9A-Z]{16})\b',
        r'\1************',
        masked
    )

    # AWS Secret Key (40 chars) - show first 4 chars
    masked = re.sub(
        r'\b([A-Za-z0-9/+=]{4})([A-Za-z0-9/+=]{36})\b',
        lambda m: m.group(1) + '****' if len(m.group(0)) == 40 else m.group(0),
        masked
    )

    # Generic API keys and tokens (20+ alphanumeric) - show first 6 and last 4 chars
    masked = re.sub(
        r'(["\']?)([a-zA-Z0-9_-]{6})([a-zA-Z0-9_-]{14,})([a-zA-Z0-9_-]{4})(["\']?)',
        r'\1\2****\4\5',
        masked
    )

    # GitHub tokens (ghp_, ghs_, etc.) - show prefix and first few chars
    masked = re.sub(
        r'\b(gh[ps]_)([a-zA-Z0-9]{6})([a-zA-Z0-9]{30,})\b',
        r'\1\2****',
        masked
    )

    # JWT tokens - show only header part
    masked = re.sub(
        r'\b(eyJ[a-zA-Z0-9_-]{10,})\.(eyJ[a-zA-Z0-9_-]+)\.([a-zA-Z0-9_-]+)\b',
        r'\1.****.**',
        masked
    )

    # Passwords in assignments - mask the value
    masked = re.sub(
        r'(password\s*[:=]\s*["\'])([^"\']{2,})(["\'])',
        r'\1****\3',
        masked,
        flags=re.IGNORECASE
    )

    # Database connection strings - mask password
    masked = re.sub(
        r'((?:postgresql|mysql|mongodb|redis)://[^:]+:)([^@]+)(@)',
        r'\1****\3',
        masked,
        flags=re.IGNORECASE
    )

    # Korean SSN - mask last 7 digits
    masked = re.sub(
        r'\b(\d{6}[-])(\d{7})\b',
        r'\1*******',
        masked
    )

    # Credit card numbers - show first 4 and last 4 digits
    masked = re.sub(
        r'\b(\d{4})[-\s]?(\d{4})[-\s]?(\d{4})[-\s]?(\d{4})\b',
        r'\1-****-****-\4',
        masked
    )

    # Private keys - show only the header
    masked = re.sub(
        r'(-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----)[\s\S]*?(-----END (?:RSA |EC |DSA )?PRIVATE KEY-----)?',
        r'\1\n[REDACTED]\n\2',
        masked
    )

    return masked