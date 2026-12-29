"""
===============================================================================
Reconnaissance Automation Dashboard - Utility Helper Module
===============================================================================
File: utils.py
Description: Essential helper utilities including target validation, socket
             resolution, file path sanitization, and JSON I/O handling.
===============================================================================
"""

import os
import re
import socket
import json
from urllib.parse import urlparse
from config import Config


def validate_target(target_input):
    """
    Validates user input to ensure it is a properly structured IP address,
    domain name, or URL. Resolves domain names to IP addresses.

    Args:
        target_input (str): The raw user input from the dashboard interface.

    Returns:
        tuple: (is_valid (bool), resolved_ip (str), message (str))
    """
    if not target_input or not isinstance(target_input, str):
        return False, "", "Target input cannot be empty."

    cleaned_input = target_input.strip().lower()

    # Strip scheme if user pasted a full URL (e.g., http://example.com)
    if cleaned_input.startswith(('http://', 'https://')):
        parsed = urlparse(cleaned_input)
        cleaned_input = parsed.netloc or parsed.path

    # Strip trailing slashes or pathing/port segments
    cleaned_input = cleaned_input.split('/')[0].split(':')[0]

    if not cleaned_input:
        return False, "", "Invalid target structure provided."

    # Check 1: Validate as IPv4 address
    ipv4_pattern = re.compile(
        r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
        r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
    )
    if ipv4_pattern.match(cleaned_input):
        return True, cleaned_input, "Target is a valid IPv4 address."

    # Check 2: Validate as Hostname / Domain name
    domain_pattern = re.compile(
        r'^(?:[a-zA-Z0-9]'
        r'(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
        r'[a-zA-Z]{2,}$'
    )
    if domain_pattern.match(cleaned_input) or cleaned_input == "localhost":
        try:
            # Attempt DNS resolution to confirm domain exists and resolve IP
            resolved_ip = socket.gethostbyname(cleaned_input)
            return True, resolved_ip, f"Target resolved to {resolved_ip}."
        except socket.gaierror:
            return False, "", f"Could not resolve domain name '{cleaned_input}'."

    return False, "", "Invalid IP address or domain format."


def resolve_reverse_dns(ip_address):
    """
    Performs a reverse DNS lookup to identify associated hostnames for an IP.

    Args:
        ip_address (str): Target IPv4 address.

    Returns:
        str: Primary resolved hostname or 'N/A' if lookup fails.
    """
    try:
        hostname, _, _ = socket.gethostbyaddr(ip_address)
        return hostname
    except (socket.herror, socket.gaierror, TimeoutError):
        return "N/A"


def sanitize_filename(filename):
    """
    Sanitizes string inputs to create secure, cross-platform friendly filenames.

    Args:
        filename (str): Raw target name or scan string.

    Returns:
        str: Cleaned string safe for disk write operations.
    """
    # Replace non-alphanumeric characters with underscores
    sanitized = re.sub(r'[^a-zA-Z0-9_\-]', '_', filename)
    # Reduce duplicate underscores
    sanitized = re.sub(r'_+', '_', sanitized)
    return sanitized.strip('_')[:50]


def save_json_data(filepath, data):
    """
    Writes data structures into a formatted JSON file.

    Args:
        filepath (str): Target filesystem output location.
        data (dict/list): Content to serialize.

    Returns:
        bool: True if write succeeded, False otherwise.
    """
    try:
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
        return True
    except Exception as err:
        print(f"[ERROR] Failed to write JSON file ({filepath}): {err}")
        return False


def load_json_data(filepath):
    """
    Reads and parses a JSON file from disk safely.

    Args:
        filepath (str): Target file location.

    Returns:
        dict/list: Parsed JSON payload, or None on failure.
    """
    if not os.path.exists(filepath):
        return None

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as err:
        print(f"[ERROR] Failed to read JSON file ({filepath}): {err}")
        return None