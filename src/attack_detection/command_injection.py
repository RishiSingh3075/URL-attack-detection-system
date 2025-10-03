"""
Command Injection Detection Module

This module detects command injection attacks that attempt to execute
system commands through vulnerable application parameters.
"""

import re
import urllib.parse
import logging
from typing import List, Dict, Optional
from . import DetectionResult, AttackType, SeverityLevel


class CommandInjectionDetector:
    """Command injection attack detector."""
    
    def __init__(self, config: Optional[Dict] = None):
        """Initialize the command injection detector."""
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.confidence_threshold = self.config.get('confidence_threshold', 0.8)
        
        # Command injection patterns for different OS
        self.linux_patterns = [
            r';\s*(ls|cat|pwd|whoami|id|uname)',
            r'\|\s*(ls|cat|pwd|whoami|id|uname)',
            r'`[^`]*`',  # Backticks
            r'\$\([^)]*\)',  # Command substitution
        ]
        
        self.windows_patterns = [
            r';\s*(dir|type|whoami|systeminfo)',
            r'\|\s*(dir|type|whoami|systeminfo)',
            r'&\s*(dir|type|whoami|systeminfo)',
        ]
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """Detect command injection attacks."""
        results = []
        
        try:
            parsed_url = urllib.parse.urlparse(url)
            query_params = urllib.parse.parse_qs(parsed_url.query)
            
            for param_name, param_values in query_params.items():
                for param_value in param_values:
                    decoded_value = urllib.parse.unquote_plus(param_value)
                    
                    # Check Linux patterns
                    for pattern in self.linux_patterns:
                        if re.search(pattern, decoded_value, re.IGNORECASE):
                            result = DetectionResult(
                                attack_type=AttackType.COMMAND_INJECTION,
                                severity=SeverityLevel.CRITICAL,
                                confidence=0.9,
                                url=url,
                                parameter=param_name,
                                payload=decoded_value,
                                description="Linux command injection detected",
                                evidence=f"Command pattern found: {pattern}"
                            )
                            results.append(result)
                    
                    # Check Windows patterns
                    for pattern in self.windows_patterns:
                        if re.search(pattern, decoded_value, re.IGNORECASE):
                            result = DetectionResult(
                                attack_type=AttackType.COMMAND_INJECTION,
                                severity=SeverityLevel.CRITICAL,
                                confidence=0.9,
                                url=url,
                                parameter=param_name,
                                payload=decoded_value,
                                description="Windows command injection detected",
                                evidence=f"Command pattern found: {pattern}"
                            )
                            results.append(result)
                
        except Exception as e:
            self.logger.error(f"Error detecting command injection: {e}")
        
        return results
    
    def get_stats(self) -> Dict[str, any]:
        """Get detector statistics."""
        return {
            'linux_patterns': len(self.linux_patterns),
            'windows_patterns': len(self.windows_patterns),
            'confidence_threshold': self.confidence_threshold
        }
