"""Brute Force Detection Module"""

import logging
import time
from collections import defaultdict, deque
from typing import List, Dict, Optional
from . import DetectionResult, AttackType, SeverityLevel


class BruteForceDetector:
    """Brute force and credential stuffing detector."""
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.max_attempts = self.config.get('max_attempts', 10)
        self.time_window = self.config.get('time_window_minutes', 5) * 60
        
        # Track login attempts by IP
        self.login_attempts = defaultdict(deque)
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """Detect brute force attacks."""
        results = []
        
        # Check if this is a login-related endpoint
        if any(keyword in url.lower() for keyword in ['login', 'auth', 'signin', 'logon']):
            source_ip = kwargs.get('source_ip', '127.0.0.1')
            current_time = time.time()
            
            # Record this attempt
            self.login_attempts[source_ip].append(current_time)
            
            # Clean old attempts outside time window
            while (self.login_attempts[source_ip] and 
                   current_time - self.login_attempts[source_ip][0] > self.time_window):
                self.login_attempts[source_ip].popleft()
            
            # Check if attempts exceed threshold
            if len(self.login_attempts[source_ip]) > self.max_attempts:
                result = DetectionResult(
                    attack_type=AttackType.BRUTE_FORCE,
                    severity=SeverityLevel.HIGH,
                    confidence=0.9,
                    url=url,
                    source_ip=source_ip,
                    description="Brute force attack detected",
                    evidence=f"{len(self.login_attempts[source_ip])} attempts in {self.time_window/60} minutes",
                    metadata={
                        'attempt_count': len(self.login_attempts[source_ip]),
                        'time_window_minutes': self.time_window / 60
                    }
                )
                results.append(result)
        
        return results
    
    def get_stats(self) -> Dict[str, any]:
        return {
            'max_attempts': self.max_attempts,
            'time_window_minutes': self.time_window / 60,
            'tracked_ips': len(self.login_attempts)
        }
