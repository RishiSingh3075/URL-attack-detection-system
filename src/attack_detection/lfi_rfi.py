"""Local/Remote File Inclusion Detection Module"""

import re
import urllib.parse
import logging
from typing import List, Dict, Optional
from . import DetectionResult, AttackType, SeverityLevel


class LFIRFIDetector:
    """Local and Remote File Inclusion detector."""
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.confidence_threshold = self.config.get('confidence_threshold', 0.8)
        
        self.lfi_patterns = [
            r'\.\./', r'\.\.\\', r'/etc/passwd', r'C:\\windows\\',
            r'php://filter', r'php://input', r'data://'
        ]
        
        self.rfi_patterns = [
            r'https?://', r'ftp://', r'file://'
        ]
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """Detect LFI/RFI attacks."""
        results = []
        
        try:
            parsed_url = urllib.parse.urlparse(url)
            query_params = urllib.parse.parse_qs(parsed_url.query)
            
            for param_name, param_values in query_params.items():
                for param_value in param_values:
                    decoded_value = urllib.parse.unquote_plus(param_value)
                    
                    # Check LFI patterns
                    for pattern in self.lfi_patterns:
                        if re.search(pattern, decoded_value, re.IGNORECASE):
                            result = DetectionResult(
                                attack_type=AttackType.LFI_RFI,
                                severity=SeverityLevel.HIGH,
                                confidence=0.85,
                                url=url,
                                parameter=param_name,
                                payload=decoded_value,
                                description="Local File Inclusion detected",
                                evidence=f"LFI pattern: {pattern}"
                            )
                            results.append(result)
                    
                    # Check RFI patterns
                    for pattern in self.rfi_patterns:
                        if re.search(pattern, decoded_value, re.IGNORECASE):
                            result = DetectionResult(
                                attack_type=AttackType.LFI_RFI,
                                severity=SeverityLevel.CRITICAL,
                                confidence=0.9,
                                url=url,
                                parameter=param_name,
                                payload=decoded_value,
                                description="Remote File Inclusion detected",
                                evidence=f"RFI pattern: {pattern}"
                            )
                            results.append(result)
                
        except Exception as e:
            self.logger.error(f"Error detecting LFI/RFI: {e}")
        
        return results
    
    def get_stats(self) -> Dict[str, any]:
        return {
            'lfi_patterns': len(self.lfi_patterns),
            'rfi_patterns': len(self.rfi_patterns)
        }
