"""HTTP Parameter Pollution Detection Module"""

import urllib.parse
import logging
from typing import List, Dict, Optional
from . import DetectionResult, AttackType, SeverityLevel


class HTTPParameterPollutionDetector:
    """HTTP Parameter Pollution detector."""
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.confidence_threshold = self.config.get('confidence_threshold', 0.7)
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """Detect HTTP Parameter Pollution."""
        results = []
        
        try:
            parsed_url = urllib.parse.urlparse(url)
            query_params = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=True)
            
            # Check for duplicate parameters
            for param_name, param_values in query_params.items():
                if len(param_values) > 1:
                    # Multiple values for same parameter - potential HPP
                    result = DetectionResult(
                        attack_type=AttackType.HTTP_PARAMETER_POLLUTION,
                        severity=SeverityLevel.MEDIUM,
                        confidence=0.8,
                        url=url,
                        parameter=param_name,
                        payload=f"Multiple values: {param_values}",
                        description="HTTP Parameter Pollution detected",
                        evidence=f"Parameter '{param_name}' appears {len(param_values)} times",
                        metadata={
                            'parameter_count': len(param_values),
                            'values': param_values
                        }
                    )
                    results.append(result)
                
        except Exception as e:
            self.logger.error(f"Error detecting HPP: {e}")
        
        return results
    
    def get_stats(self) -> Dict[str, any]:
        return {'confidence_threshold': self.confidence_threshold}
