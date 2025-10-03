"""
Directory Traversal Detection Module

This module detects directory traversal attacks (also known as path traversal)
that attempt to access files and directories outside the web application's root directory.

Classes:
    DirectoryTraversalDetector: Main detection engine for path traversal attacks
"""

import re
import urllib.parse
import logging
from typing import List, Dict, Optional
from . import DetectionResult, AttackType, SeverityLevel


class DirectoryTraversalDetector:
    """Directory traversal attack detector."""
    
    def __init__(self, config: Optional[Dict] = None):
        """Initialize the directory traversal detector."""
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.confidence_threshold = self.config.get('confidence_threshold', 0.8)
        
        # Common directory traversal patterns
        self.patterns = [
            r'\.\./',  # Standard traversal
            r'\.\.\\',  # Windows traversal
            r'%2e%2e%2f',  # URL encoded ../
            r'%2e%2e%5c',  # URL encoded ..\
            r'\.\.%2f',  # Mixed encoding
            r'\.\.%5c',  # Mixed encoding
            r'%c0%ae%c0%ae%c0%af',  # Unicode encoding
            r'\.\.;/',  # Semicolon bypass
            r'\.\.//',  # Double slash
        ]
        
        # Sensitive files commonly targeted
        self.sensitive_files = [
            'etc/passwd', 'etc/shadow', 'windows/system32/config/sam',
            'boot.ini', 'windows/win.ini', 'etc/hosts',
            'proc/version', 'proc/self/environ'
        ]
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """Detect directory traversal attacks in URL."""
        results = []
        
        try:
            parsed_url = urllib.parse.urlparse(url)
            query_params = urllib.parse.parse_qs(parsed_url.query)
            
            # Check query parameters
            for param_name, param_values in query_params.items():
                for param_value in param_values:
                    param_results = self._analyze_parameter(param_name, param_value, url)
                    results.extend(param_results)
            
            # Check path component
            if parsed_url.path:
                path_results = self._analyze_parameter("path", parsed_url.path, url)
                results.extend(path_results)
                
        except Exception as e:
            self.logger.error(f"Error detecting directory traversal in {url}: {e}")
        
        return results
    
    def _analyze_parameter(self, param_name: str, param_value: str, url: str) -> List[DetectionResult]:
        """Analyze parameter for directory traversal patterns."""
        results = []
        decoded_value = urllib.parse.unquote_plus(param_value)
        
        # Check for traversal patterns
        for pattern in self.patterns:
            if re.search(pattern, decoded_value, re.IGNORECASE):
                confidence = 0.8
                
                # Increase confidence if targeting sensitive files
                for sensitive_file in self.sensitive_files:
                    if sensitive_file in decoded_value.lower():
                        confidence = 0.95
                        break
                
                if confidence >= self.confidence_threshold:
                    result = DetectionResult(
                        attack_type=AttackType.DIRECTORY_TRAVERSAL,
                        severity=SeverityLevel.HIGH,
                        confidence=confidence,
                        url=url,
                        parameter=param_name,
                        payload=decoded_value,
                        description="Directory traversal attack detected",
                        evidence=f"Traversal pattern found: {pattern}"
                    )
                    results.append(result)
        
        return results
    
    def get_stats(self) -> Dict[str, any]:
        """Get detector statistics."""
        return {
            'patterns_count': len(self.patterns),
            'sensitive_files_count': len(self.sensitive_files),
            'confidence_threshold': self.confidence_threshold
        }
