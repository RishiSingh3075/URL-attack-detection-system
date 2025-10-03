"""Web Shell Upload Detection Module"""

import re
import logging
from typing import List, Dict, Optional
from . import DetectionResult, AttackType, SeverityLevel


class WebShellUploadDetector:
    """Web shell upload detector."""
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.confidence_threshold = self.config.get('confidence_threshold', 0.9)
        
        self.dangerous_extensions = ['.php', '.asp', '.aspx', '.jsp', '.py', '.pl', '.rb']
        self.shell_patterns = [
            r'eval\s*\(',
            r'exec\s*\(',
            r'system\s*\(',
            r'shell_exec\s*\(',
            r'passthru\s*\(',
            r'base64_decode\s*\(',
            r'\$_(?:GET|POST|REQUEST)\s*\[',
        ]
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """Detect web shell upload attempts."""
        results = []
        
        # Check if this is a file upload endpoint
        if any(keyword in url.lower() for keyword in ['upload', 'file', 'attach']):
            headers = kwargs.get('headers', {})
            body = kwargs.get('body', '')
            
            # Check for multipart form data (file upload)
            if 'multipart/form-data' in headers.get('content-type', ''):
                # Look for dangerous file extensions in body
                for ext in self.dangerous_extensions:
                    if ext in body:
                        confidence = 0.7
                        
                        # Check for shell code patterns
                        for pattern in self.shell_patterns:
                            if re.search(pattern, body, re.IGNORECASE):
                                confidence = 0.95
                                break
                        
                        if confidence >= self.confidence_threshold:
                            result = DetectionResult(
                                attack_type=AttackType.WEB_SHELL_UPLOAD,
                                severity=SeverityLevel.CRITICAL,
                                confidence=confidence,
                                url=url,
                                description="Web shell upload detected",
                                evidence=f"Dangerous file extension {ext} with suspicious content"
                            )
                            results.append(result)
        
        return results
    
    def get_stats(self) -> Dict[str, any]:
        return {
            'dangerous_extensions': len(self.dangerous_extensions),
            'shell_patterns': len(self.shell_patterns)
        }
