"""
Server-Side Request Forgery (SSRF) Detection Module

This module detects SSRF attacks that attempt to make the server
perform requests to internal or external resources.
"""

import re
import urllib.parse
import logging
from typing import List, Dict, Optional
from . import DetectionResult, AttackType, SeverityLevel


class SSRFDetector:
    """SSRF attack detector."""
    
    def __init__(self, config: Optional[Dict] = None):
        """Initialize the SSRF detector."""
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.confidence_threshold = self.config.get('confidence_threshold', 0.7)
        
        # Common SSRF targets
        self.internal_ips = [
            r'127\.0\.0\.1', r'localhost', r'0\.0\.0\.0',
            r'10\.\d+\.\d+\.\d+', r'192\.168\.\d+\.\d+',
            r'172\.(1[6-9]|2[0-9]|3[01])\.\d+\.\d+'
        ]
        
        # Cloud metadata endpoints
        self.cloud_metadata = [
            r'169\.254\.169\.254',  # AWS, Azure, GCP
            r'metadata\.google\.internal',
            r'169\.254\.169\.254/latest/meta-data'
        ]
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """Detect SSRF attacks."""
        results = []
        
        try:
            parsed_url = urllib.parse.urlparse(url)
            query_params = urllib.parse.parse_qs(parsed_url.query)
            
            for param_name, param_values in query_params.items():
                for param_value in param_values:
                    decoded_value = urllib.parse.unquote_plus(param_value)
                    
                    # Check for internal IP addresses
                    for ip_pattern in self.internal_ips:
                        if re.search(ip_pattern, decoded_value, re.IGNORECASE):
                            result = DetectionResult(
                                attack_type=AttackType.SSRF,
                                severity=SeverityLevel.HIGH,
                                confidence=0.8,
                                url=url,
                                parameter=param_name,
                                payload=decoded_value,
                                description="SSRF attack targeting internal network",
                                evidence=f"Internal IP pattern: {ip_pattern}"
                            )
                            results.append(result)
                    
                    # Check for cloud metadata endpoints
                    for metadata_pattern in self.cloud_metadata:
                        if re.search(metadata_pattern, decoded_value, re.IGNORECASE):
                            result = DetectionResult(
                                attack_type=AttackType.SSRF,
                                severity=SeverityLevel.CRITICAL,
                                confidence=0.95,
                                url=url,
                                parameter=param_name,
                                payload=decoded_value,
                                description="SSRF attack targeting cloud metadata",
                                evidence=f"Cloud metadata endpoint: {metadata_pattern}"
                            )
                            results.append(result)
                
        except Exception as e:
            self.logger.error(f"Error detecting SSRF: {e}")
        
        return results
    
    def get_stats(self) -> Dict[str, any]:
        """Get detector statistics."""
        return {
            'internal_ip_patterns': len(self.internal_ips),
            'cloud_metadata_patterns': len(self.cloud_metadata),
            'confidence_threshold': self.confidence_threshold
        }
