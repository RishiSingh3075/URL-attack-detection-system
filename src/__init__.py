"""
URL Attack Detection System

A comprehensive cybersecurity system for detecting URL-based attacks over HTTP.
This package provides tools for attack detection, dataset generation, PCAP analysis,
and visualization of security threats.

Main Components:
- attack_detection: Core detection algorithms for various attack types
- data_generation: Tools for generating simulated attack datasets
- pcap_ingestion: Network traffic analysis and PCAP file processing
- utils: Shared utilities, logging, and export functionality
- gui: Web-based dashboard and visualization interface

Author: Security Research Team
License: MIT
Version: 1.0.0
"""

__version__ = "1.0.0"
__author__ = "Security Research Team"
__email__ = "security@example.com"
__license__ = "MIT"

# Import main classes for easy access
from .attack_detection import AttackDetector
from .data_generation import DatasetGenerator
from .pcap_ingestion import PcapAnalyzer
from .utils.exporter import ResultsExporter
from .utils.logger import SecurityLogger

# Package metadata
__all__ = [
    "AttackDetector",
    "DatasetGenerator", 
    "PcapAnalyzer",
    "ResultsExporter",
    "SecurityLogger",
]

# Configuration constants
DEFAULT_CONFIG_PATH = "config/config.yaml"
DEFAULT_DATA_PATH = "data/"
DEFAULT_LOG_PATH = "logs/"

# Attack type constants
ATTACK_TYPES = {
    "SQL_INJECTION": "sql_injection",
    "XSS": "xss", 
    "DIRECTORY_TRAVERSAL": "directory_traversal",
    "COMMAND_INJECTION": "command_injection",
    "SSRF": "ssrf",
    "LFI_RFI": "lfi_rfi",
    "BRUTE_FORCE": "brute_force",
    "HTTP_PARAMETER_POLLUTION": "http_parameter_pollution",
    "XML_EXTERNAL_ENTITY": "xml_external_entity",
    "WEB_SHELL_UPLOAD": "web_shell_upload",
    "TYPOSQUATTING": "typosquatting",
}

# Severity levels
SEVERITY_LEVELS = {
    "LOW": 1,
    "MEDIUM": 2, 
    "HIGH": 3,
    "CRITICAL": 4,
}

def get_version():
    """Return the current version of the package."""
    return __version__

def get_supported_attacks():
    """Return a list of supported attack types."""
    return list(ATTACK_TYPES.values())

def get_severity_levels():
    """Return available severity levels."""
    return list(SEVERITY_LEVELS.keys())
