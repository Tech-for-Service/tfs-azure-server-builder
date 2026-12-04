"""Retry decorator, input validation and semver helpers."""

import random
import re
import time
from azure.core.exceptions import HttpResponseError
from functools import wraps

from .constants import Colors


# =============================================================================
# Retry Logic
# =============================================================================

def retry_with_backoff(
    max_retries: int = 3,
    base_delay: float = 2.0,
    max_delay: float = 60.0,
    exponential_base: float = 2.0,
    jitter: bool = True,
    exceptions: tuple = (HttpResponseError,)
):
    """
    Retry decorator with exponential backoff and jitter.

    Handles common Azure transient errors:
    - HTTP 429 (throttling) - respects Retry-After header
    - HTTP 500/502/503 (server errors)
    - HTTP 403 on RBAC operations (waits for propagation)
    - Network timeouts

    Args:
        max_retries: Maximum number of retry attempts (default: 3)
        base_delay: Initial delay in seconds (default: 2.0)
        max_delay: Maximum delay in seconds (default: 60.0)
        exponential_base: Base for exponential backoff (default: 2.0)
        jitter: Add random jitter to prevent thundering herd (default: True)
        exceptions: Tuple of exceptions to catch and retry (default: HttpResponseError)

    Returns:
        Decorated function with retry logic
    """
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            retry_count = 0

            while retry_count <= max_retries:
                try:
                    return func(*args, **kwargs)

                except exceptions as e:
                    if retry_count == max_retries:
                        raise

                    # Determine delay based on error type
                    delay = min(base_delay * (exponential_base ** retry_count), max_delay)

                    # Check for Retry-After header (HTTP 429 throttling)
                    if isinstance(e, HttpResponseError) and hasattr(e, 'response'):
                        retry_after = e.response.headers.get('Retry-After')
                        if retry_after:
                            try:
                                delay = float(retry_after)
                            except ValueError:
                                pass

                        # Special handling for RBAC 403 errors (propagation delays)
                        if hasattr(e, 'status_code') and e.status_code == 403:
                            delay = max(delay, 30.0)  # Wait at least 30s for RBAC

                    # Add jitter to prevent thundering herd
                    if jitter:
                        delay = delay * (0.5 + random.random())

                    retry_count += 1
                    print(f"{Colors.YELLOW}⚠ Attempt {retry_count}/{max_retries} failed: {e}{Colors.NC}")
                    print(f"{Colors.YELLOW}  Retrying in {delay:.1f}s...{Colors.NC}")
                    time.sleep(delay)

            return None
        return wrapper
    return decorator


# =============================================================================
# Utility Functions
# =============================================================================

def validate_safe_identifier(value: str, field_name: str) -> str:
    """
    Validate that a value is safe for use in commands, file paths, and configuration.

    This prevents command injection, path traversal, and other security vulnerabilities
    when user-controlled values are used in subprocess calls or file operations.

    Args:
        value: The string to validate
        field_name: Name of the field (for error messages)

    Returns:
        The validated value (unchanged if valid)

    Raises:
        ValueError: If value contains unsafe characters or patterns

    Examples:
        >>> validate_safe_identifier("azureuser", "username")
        'azureuser'

        >>> validate_safe_identifier("user; rm -rf /", "username")
        ValueError: Invalid username: Only letters, numbers, hyphens, and underscores allowed.

        >>> validate_safe_identifier("../../etc/passwd", "filename")
        ValueError: Invalid filename: Path traversal characters not allowed.
    """
    import re

    # Check for None or empty
    if not value:
        raise ValueError(f"Invalid {field_name}: Value cannot be empty")

    # Only allow alphanumeric, hyphens, and underscores
    # No spaces, semicolons, quotes, backticks, or other special chars
    if not re.match(r'^[a-zA-Z0-9_-]+$', value):
        raise ValueError(
            f"Invalid {field_name}: '{value}'\n"
            f"Only letters, numbers, hyphens, and underscores allowed."
        )

    # Prevent path traversal
    if '..' in value or '/' in value or '\\' in value:
        raise ValueError(
            f"Invalid {field_name}: '{value}'\n"
            f"Path traversal characters not allowed."
        )

    # Reasonable length check (Azure resource name limits)
    if len(value) > 64:
        raise ValueError(
            f"Invalid {field_name}: '{value}'\n"
            f"Maximum length is 64 characters."
        )

    return value


def parse_semver(version: str) -> tuple:
    """Parse semantic version string into (major, minor, patch) tuple"""
    try:
        parts = version.split('.')
        if len(parts) != 3:
            return None
        return tuple(int(p) for p in parts)
    except (ValueError, AttributeError):
        return None


def compare_semver(version1: str, version2: str) -> int:
    """Compare two semantic versions. Returns: -1 if v1 < v2, 0 if equal, 1 if v1 > v2"""
    v1 = parse_semver(version1)
    v2 = parse_semver(version2)

    if v1 is None or v2 is None:
        return None

    if v1 < v2:
        return -1
    elif v1 > v2:
        return 1
    else:
        return 0
