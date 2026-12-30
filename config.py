"""
===============================================================================
Reconnaissance Automation Dashboard - Configuration File
===============================================================================
File: config.py
Description: Defines global configuration settings, environment paths,
             Nmap default execution parameters, and directory setup.
===============================================================================
"""

import os
import platform
import tempfile

class Config:
    """
    Centralized configuration settings for the Recon Dashboard application.
    """
    # System & Platform Information
    OS_PLATFORM = platform.system()
    IS_WINDOWS = OS_PLATFORM == 'Windows'
    IS_VERCEL = bool(os.environ.get('VERCEL') or os.environ.get('VERCEL_ENV'))

    # Flask Server Settings
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'recon_dashboard_secure_key_2026'
    DEBUG = os.environ.get('FLASK_DEBUG', '0' if IS_VERCEL else '1').lower() in ('1', 'true', 'yes')
    HOST = '127.0.0.1'
    PORT = 5000

    # Project Directory Structure
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    BUNDLED_SCANS_DIR = os.path.join(BASE_DIR, 'scans')
    SCANS_DIR = os.path.join(tempfile.gettempdir(), 'recon_scans') if IS_VERCEL else BUNDLED_SCANS_DIR
    EXPORTS_DIR = os.path.join(tempfile.gettempdir(), 'recon_exports') if IS_VERCEL else os.path.join(BASE_DIR, 'exports')
    STATIC_DIR = os.path.join(BASE_DIR, 'static')
    TEMPLATES_DIR = os.path.join(BASE_DIR, 'templates')

    # Default Nmap Windows Path (Common Nmap Installation Paths on Windows)
    NMAP_WINDOWS_PATHS = [
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe"
    ]

    # Recon Engine Execution Parameters
    DEFAULT_SOCKET_TIMEOUT = 3.0  # seconds
    DEFAULT_DNS_TIMEOUT = 4.0     # seconds
    
    # Pre-configured Nmap Scanning Modes
    SCAN_PRESETS = {
        "default": "-Pn -sV --version-intensity 5",
        "quick": "-Pn -F -sV",
        "comprehensive": "-A -O -Pn -sV",
        "udp": "-Pn -sU --top-ports 50",
        "vulnerability": "-Pn -sV --script vuln",
        "stealth": "-Pn -sS -T2"
    }

    # Nmap NSE Script Presets
    NSE_SCRIPTS = {
        "default": "default",
        "safe": "safe",
        "vuln": "vuln",
        "http_title": "http-title",
        "ssl_cert": "ssl-cert",
        "banner": "banner"
    }

    @classmethod
    def get_nmap_path(cls):
        """
        Locates the executable path for Nmap depending on OS environment.
        Returns None if using system PATH or standard binary lookup.
        """
        if cls.IS_WINDOWS:
            for path in cls.NMAP_WINDOWS_PATHS:
                if os.path.exists(path):
                    return path
        return None