"""
Attack Detection Module

This module provides core functionality for detecting various types of URL-based attacks
in HTTP traffic. It includes specialized detectors for different attack vectors and
a unified detection interface.

Supported Attack Types:
- SQL Injection
- Cross-Site Scripting (XSS)
- Directory Traversal
- Command Injection
- Server-Side Request Forgery (SSRF)
- Local/Remote File Inclusion (LFI/RFI)
- Brute Force/Credential Stuffing
- HTTP Parameter Pollution
- XML External Entity (XXE) Injection
- Web Shell Upload
- Typosquatting

Main Classes:
    AttackDetector: Unified interface for all attack detection
    DetectionResult: Standardized result format for detections
    DetectionEngine: Core detection engine with configurable rules

Usage:
    from src.attack_detection import AttackDetector
    
    detector = AttackDetector()
    result = detector.analyze_url("http://example.com/search?q=<script>alert('xss')</script>")
    print(f"Attack detected: {result.attack_type}")
"""

from .sql_injection import SQLInjectionDetector
from .xss import XSSDetector
from .directory_traversal import DirectoryTraversalDetector
from .command_injection import CommandInjectionDetector
from .ssrf import SSRFDetector
from .lfi_rfi import LFIRFIDetector
from .brute_force import BruteForceDetector
from .http_parameter_pollution import HTTPParameterPollutionDetector
from .xml_external_entity import XMLExternalEntityDetector
from .web_shell_upload import WebShellUploadDetector
from .typosquatting import TyposquattingDetector

import logging
import time
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from enum import Enum


class AttackType(Enum):
    """Enumeration of supported attack types."""
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    DIRECTORY_TRAVERSAL = "directory_traversal"
    COMMAND_INJECTION = "command_injection"
    SSRF = "ssrf"
    LFI_RFI = "lfi_rfi"
    BRUTE_FORCE = "brute_force"
    HTTP_PARAMETER_POLLUTION = "http_parameter_pollution"
    XML_EXTERNAL_ENTITY = "xml_external_entity"
    WEB_SHELL_UPLOAD = "web_shell_upload"
    TYPOSQUATTING = "typosquatting"


class SeverityLevel(Enum):
    """Enumeration of severity levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class DetectionResult:
    """
    Standardized result format for attack detection.
    
    Attributes:
        attack_type: Type of attack detected
        severity: Severity level of the attack
        confidence: Confidence score (0.0 - 1.0)
        url: URL where attack was detected
        parameter: Specific parameter containing the attack
        payload: The malicious payload identified
        description: Human-readable description
        evidence: Technical evidence of the attack
        timestamp: When the detection occurred
        source_ip: Source IP address (if available)
        success: Whether the attack was successful
        metadata: Additional detection-specific data
    """
    attack_type: AttackType
    severity: SeverityLevel
    confidence: float
    url: str
    parameter: Optional[str] = None
    payload: Optional[str] = None
    description: str = ""
    evidence: str = ""
    timestamp: Optional[str] = None
    source_ip: Optional[str] = None
    success: bool = False
    metadata: Dict[str, Any] = None
    
    def __post_init__(self):
        """Initialize default values."""
        if self.timestamp is None:
            self.timestamp = datetime.now().isoformat()
        if self.metadata is None:
            self.metadata = {}


class AttackDetector:
    """
    Unified attack detection interface.
    
    This class provides a single entry point for detecting various types of
    URL-based attacks by coordinating specialized detection modules.
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the attack detector.
        
        Args:
            config: Configuration dictionary for detection settings
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Initialize specialized detectors
        self.detectors = {
            AttackType.SQL_INJECTION: SQLInjectionDetector(self.config.get('sql_injection', {})),
            AttackType.XSS: XSSDetector(self.config.get('xss', {})),
            AttackType.DIRECTORY_TRAVERSAL: DirectoryTraversalDetector(self.config.get('directory_traversal', {})),
            AttackType.COMMAND_INJECTION: CommandInjectionDetector(self.config.get('command_injection', {})),
            AttackType.SSRF: SSRFDetector(self.config.get('ssrf', {})),
            AttackType.LFI_RFI: LFIRFIDetector(self.config.get('lfi_rfi', {})),
            AttackType.BRUTE_FORCE: BruteForceDetector(self.config.get('brute_force', {})),
            AttackType.HTTP_PARAMETER_POLLUTION: HTTPParameterPollutionDetector(self.config.get('http_parameter_pollution', {})),
            AttackType.XML_EXTERNAL_ENTITY: XMLExternalEntityDetector(self.config.get('xml_external_entity', {})),
            AttackType.WEB_SHELL_UPLOAD: WebShellUploadDetector(self.config.get('web_shell_upload', {})),
            AttackType.TYPOSQUATTING: TyposquattingDetector(self.config.get('typosquatting', {})),
        }
        
        # Global detection settings
        self.enabled_detectors = set(self.config.get('enabled_detectors', list(AttackType)))
        self.confidence_threshold = self.config.get('confidence_threshold', 0.7)
        self.max_concurrent_detections = self.config.get('max_concurrent_detections', 10)
    
    def analyze_url(self, url: str, **kwargs) -> List[DetectionResult]:
        """
        Analyze a URL for potential attacks.
        
        Args:
            url: URL to analyze
            **kwargs: Additional context (headers, body, method, etc.)
            
        Returns:
            List of DetectionResult objects for any attacks found
        """
        self.logger.debug(f"Analyzing URL: {url}")
        
        results = []
        
        # Run each enabled detector
        for attack_type, detector in self.detectors.items():
            if attack_type in self.enabled_detectors:
                try:
                    detection_results = detector.detect(url, **kwargs)
                    
                    # Filter by confidence threshold
                    filtered_results = [
                        result for result in detection_results
                        if result.confidence >= self.confidence_threshold
                    ]
                    
                    results.extend(filtered_results)
                    
                except Exception as e:
                    self.logger.error(f"Error in {attack_type.value} detector: {e}")
        
        # Sort by severity and confidence
        results.sort(key=lambda r: (r.severity.value, r.confidence), reverse=True)
        
        return results
    
    def analyze_request(self, method: str, url: str, headers: Dict[str, str], 
                       body: str = "") -> List[DetectionResult]:
        """
        Analyze a complete HTTP request for attacks.
        
        Args:
            method: HTTP method
            url: Request URL
            headers: HTTP headers
            body: Request body
            
        Returns:
            List of DetectionResult objects
        """
        return self.analyze_url(
            url,
            method=method,
            headers=headers,
            body=body
        )
    
    def analyze_batch(self, urls: List[str], **kwargs) -> Dict[str, List[DetectionResult]]:
        """
        Analyze multiple URLs in batch.
        
        Args:
            urls: List of URLs to analyze
            **kwargs: Additional context for all URLs
            
        Returns:
            Dictionary mapping URLs to their detection results
        """
        results = {}
        
        for url in urls:
            try:
                url_results = self.analyze_url(url, **kwargs)
                results[url] = url_results
            except Exception as e:
                self.logger.error(f"Error analyzing URL {url}: {e}")
                results[url] = []
        
        return results
    
    def get_detector_stats(self) -> Dict[str, Any]:
        """
        Get statistics about the detection engine.
        
        Returns:
            Dictionary containing detector statistics
        """
        stats = {
            'enabled_detectors': [dt.value for dt in self.enabled_detectors],
            'total_detectors': len(self.detectors),
            'confidence_threshold': self.confidence_threshold,
            'detector_status': {},
        }
        
        for attack_type, detector in self.detectors.items():
            try:
                detector_stats = detector.get_stats() if hasattr(detector, 'get_stats') else {}
                stats['detector_status'][attack_type.value] = {
                    'enabled': attack_type in self.enabled_detectors,
                    'status': 'active',
                    **detector_stats
                }
            except Exception as e:
                stats['detector_status'][attack_type.value] = {
                    'enabled': attack_type in self.enabled_detectors,
                    'status': 'error',
                    'error': str(e)
                }
        
        return stats
    
    def enable_detector(self, attack_type: AttackType):
        """Enable a specific detector."""
        self.enabled_detectors.add(attack_type)
        self.logger.info(f"Enabled {attack_type.value} detector")
    
    def disable_detector(self, attack_type: AttackType):
        """Disable a specific detector."""
        self.enabled_detectors.discard(attack_type)
        self.logger.info(f"Disabled {attack_type.value} detector")
    
    def update_config(self, config: Dict[str, Any]):
        """
        Update detector configuration.
        
        Args:
            config: New configuration dictionary
        """
        self.config.update(config)
        
        # Update global settings
        if 'confidence_threshold' in config:
            self.confidence_threshold = config['confidence_threshold']
        
        if 'enabled_detectors' in config:
            self.enabled_detectors = set(config['enabled_detectors'])
        
        # Update individual detector configs
        for attack_type, detector in self.detectors.items():
            detector_config = config.get(attack_type.value, {})
            if detector_config and hasattr(detector, 'update_config'):
                detector.update_config(detector_config)


# Export main classes and enums
__all__ = [
    "AttackDetector",
    "DetectionResult", 
    "AttackType",
    "SeverityLevel",
    "SQLInjectionDetector",
    "XSSDetector",
    "DirectoryTraversalDetector",
    "CommandInjectionDetector",
    "SSRFDetector",
    "LFIRFIDetector",
    "BruteForceDetector",
    "HTTPParameterPollutionDetector",
    "XMLExternalEntityDetector",
    "WebShellUploadDetector",
    "TyposquattingDetector",
]
