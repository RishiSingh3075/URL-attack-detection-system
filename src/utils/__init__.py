"""
Utilities Module

This module provides shared utility functions and classes used across
the URL Attack Detection System.

Components:
- SecurityLogger: Comprehensive logging system for security events
- ResultsExporter: Export functionality for analysis results
- ConfigManager: Configuration management utilities
- DataHelpers: Data processing and validation helpers

Main Classes:
    SecurityLogger: Advanced logging with security-specific features
    ResultsExporter: Multi-format result export capabilities
    ConfigManager: Configuration loading and validation
    DataHelpers: Common data processing utilities
"""

from .logger import SecurityLogger
from .exporter import ResultsExporter, ExportFormat
from .helpers import ConfigManager, DataHelpers, URLProcessor, IPAnalyzer

__all__ = [
    "SecurityLogger",
    "ResultsExporter", 
    "ExportFormat",
    "ConfigManager",
    "DataHelpers",
    "URLProcessor",
    "IPAnalyzer",
]

# Utility constants
DEFAULT_LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
DEFAULT_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Export format constants
SUPPORTED_EXPORT_FORMATS = ["csv", "json", "xml", "html", "pdf"]

# Common regular expressions
COMMON_PATTERNS = {
    'ip_address': r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$',
    'url': r'^https?://(?:[-\w.])+(?:\:[0-9]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.]*))?(?:\#(?:[\w.]*))?)?$',
    'domain': r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$',
}

def get_version():
    """Get the utils module version."""
    return "1.0.0"

def get_supported_formats():
    """Get list of supported export formats."""
    return SUPPORTED_EXPORT_FORMATS.copy()
