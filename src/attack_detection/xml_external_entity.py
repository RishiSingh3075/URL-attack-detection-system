"""XML External Entity (XXE) Detection Module"""

import re
import logging
from typing import List, Dict, Optional
from . import DetectionResult, AttackType, SeverityLevel


class XMLExternalEntityDetector:
    """XXE attack detector."""
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.confidence_threshold = self.config.get('confidence_threshold', 0.8)
        
        self.xxe_patterns = [
            r'<!ENTITY.*?>',
            r'<!DOCTYPE.*\[.*<!ENTITY',
            r'&\w+;',
            r'SYSTEM\s+["\']',
            r'file://',
            r'php://filter'
        ]
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """Detect XXE attacks."""
        results = []
        
        # Check POST body for XML content
        body = kwargs.get('body', '')
        headers = kwargs.get('headers', {})
        
        # Look for XML content type or XML in body
        if ('xml' in headers.get('content-type', '').lower() or 
            any(xml_indicator in body for xml_indicator in ['<?xml', '<!DOCTYPE', '<root'])):
            
            for pattern in self.xxe_patterns:
                if re.search(pattern, body, re.IGNORECASE | re.DOTALL):
                    result = DetectionResult(
                        attack_type=AttackType.XML_EXTERNAL_ENTITY,
                        severity=SeverityLevel.HIGH,
                        confidence=0.85,
                        url=url,
                        payload=body[:200],  # First 200 chars
                        description="XXE attack detected",
                        evidence=f"XXE pattern found: {pattern}"
                    )
                    results.append(result)
        
        return results
    
    def get_stats(self) -> Dict[str, any]:
        return {'xxe_patterns': len(self.xxe_patterns)}
