"""
Data Generation Module

This module provides tools for generating simulated attack datasets using
various cybersecurity testing tools and techniques.

The module includes simulators for:
- SQLMap: SQL injection attack generation
- Burp Suite: Web application security testing scenarios
- XSStrike: Cross-Site Scripting (XSS) attack patterns
- Commix: Command injection attack simulation

Main Classes:
    DatasetGenerator: Coordinated dataset generation using all simulators
    SQLMapSimulator: SQL injection attack simulation
    BurpSuiteSimulator: Web application security testing simulation
    XSStrikeSimulator: XSS attack pattern generation
    CommixSimulator: Command injection attack simulation
    CombinedSimulator: XSS and command injection combined

Usage:
    from src.data_generation import DatasetGenerator, GenerationConfig
    
    config = GenerationConfig(records_per_type=500)
    generator = DatasetGenerator(config)
    results = generator.generate_comprehensive_dataset()
"""

from .generate_dataset import DatasetGenerator, AttackRecord, GenerationConfig
from .sqlmap_simulator import SQLMapSimulator, SQLInjectionPayload
from .burp_suite_simulator import BurpSuiteSimulator, BurpRequest, BurpResponse, BurpVulnerability
from .xsstrike_commix_simulator import (
    CombinedSimulator, XSStrikeSimulator, CommixSimulator,
    XSSPayload, CommandInjectionPayload, XSSContext, CommandInjectionType
)

__all__ = [
    # Main coordinator
    "DatasetGenerator",
    "AttackRecord", 
    "GenerationConfig",
    
    # SQLMap simulator
    "SQLMapSimulator",
    "SQLInjectionPayload",
    
    # Burp Suite simulator
    "BurpSuiteSimulator",
    "BurpRequest",
    "BurpResponse", 
    "BurpVulnerability",
    
    # XSS and Command Injection simulators
    "CombinedSimulator",
    "XSStrikeSimulator",
    "CommixSimulator",
    "XSSPayload",
    "CommandInjectionPayload",
    "XSSContext",
    "CommandInjectionType",
]

# Module version
__version__ = "1.0.0"

# Supported attack types
SUPPORTED_ATTACK_TYPES = [
    "sql_injection",
    "xss",
    "command_injection", 
    "directory_traversal",
    "csrf",
    "file_upload",
    "xxe",
    "ssrf",
    "lfi_rfi",
]

# Supported output formats
SUPPORTED_OUTPUT_FORMATS = [
    "csv",
    "json", 
    "xml",
]

def get_supported_attack_types():
    """Return list of supported attack types."""
    return SUPPORTED_ATTACK_TYPES.copy()

def get_supported_output_formats():
    """Return list of supported output formats."""
    return SUPPORTED_OUTPUT_FORMATS.copy()

def create_default_config(**kwargs):
    """
    Create a default generation configuration with optional overrides.
    
    Args:
        **kwargs: Configuration overrides
        
    Returns:
        GenerationConfig: Configured generation settings
    """
    return GenerationConfig(**kwargs)
