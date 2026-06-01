import re


def detect_ioc_type(value: str) -> str:
    """Auto-detect the IOC type from the value."""
    value = value.strip()

    # MD5 hash
    if re.match(r"^[a-fA-F0-9]{32}$", value):
        return "hash"
    # SHA1 hash
    if re.match(r"^[a-fA-F0-9]{40}$", value):
        return "hash"
    # SHA256 hash
    if re.match(r"^[a-fA-F0-9]{64}$", value):
        return "hash"
    # IPv4 address
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", value):
        return "ip"
    # IPv6 address
    if re.match(r"^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$", value):
        return "ip"
    # URL
    if re.match(r"^https?://", value):
        return "url"
    # Domain
    if re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$", value):
        return "domain"

    return "unknown"


def sanitize_ioc_value(value: str) -> str:
    """Sanitize IOC input to prevent injection attacks."""
    value = value.strip()
    # Remove any control characters
    value = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", value)
    # Limit length
    return value[:2048]
