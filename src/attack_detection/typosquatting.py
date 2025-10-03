"""Typosquatting Detection Module"""

import difflib
import logging
from typing import List, Dict, Optional, Set
from . import DetectionResult, AttackType, SeverityLevel


class TyposquattingDetector:
    """Typosquatting attack detector."""
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.similarity_threshold = self.config.get('similarity_threshold', 0.8)
        
        # Load known legitimate domains
        self.legitimate_domains = self._load_legitimate_domains()
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """Detect typosquatting attempts."""
        results = []
        
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Check domain against known legitimate domains
            for legit_domain in self.legitimate_domains:
                similarity = difflib.SequenceMatcher(None, domain, legit_domain).ratio()
                
                if (similarity >= self.similarity_threshold and 
                    domain != legit_domain and
                    self._is_typosquatting(domain, legit_domain)):
                    
                    result = DetectionResult(
                        attack_type=AttackType.TYPOSQUATTING,
                        severity=SeverityLevel.MEDIUM,
                        confidence=similarity,
                        url=url,
                        description="Typosquatting domain detected",
                        evidence=f"Domain '{domain}' similar to '{legit_domain}' (similarity: {similarity:.2f})",
                        metadata={
                            'target_domain': legit_domain,
                            'suspicious_domain': domain,
                            'similarity_score': similarity
                        }
                    )
                    results.append(result)
                
        except Exception as e:
            self.logger.error(f"Error detecting typosquatting: {e}")
        
        return results
    
    def _load_legitimate_domains(self) -> Set[str]:
        """Load list of legitimate domains to compare against."""
        # This would typically load from a file or database
        return {
            'google.com', 'facebook.com', 'amazon.com', 'microsoft.com',
            'apple.com', 'github.com', 'stackoverflow.com', 'linkedin.com',
            'twitter.com', 'instagram.com', 'youtube.com', 'netflix.com'
        }
    
    def _is_typosquatting(self, suspicious_domain: str, legitimate_domain: str) -> bool:
        """Determine if the suspicious domain is likely typosquatting."""
        # Common typosquatting techniques
        
        # Character substitution (e.g., googIe.com with capital i)
        if self._has_character_substitution(suspicious_domain, legitimate_domain):
            return True
        
        # Character omission (e.g., gogle.com)
        if self._has_character_omission(suspicious_domain, legitimate_domain):
            return True
        
        # Character insertion (e.g., gooogle.com)
        if self._has_character_insertion(suspicious_domain, legitimate_domain):
            return True
        
        # Subdomain spoofing (e.g., google.evil.com)
        if legitimate_domain in suspicious_domain and suspicious_domain != legitimate_domain:
            return True
        
        return False
    
    def _has_character_substitution(self, suspicious: str, legitimate: str) -> bool:
        """Check for character substitution."""
        if len(suspicious) != len(legitimate):
            return False
        
        differences = sum(1 for a, b in zip(suspicious, legitimate) if a != b)
        return 1 <= differences <= 2
    
    def _has_character_omission(self, suspicious: str, legitimate: str) -> bool:
        """Check for character omission."""
        return len(legitimate) - len(suspicious) == 1
    
    def _has_character_insertion(self, suspicious: str, legitimate: str) -> bool:
        """Check for character insertion."""
        return len(suspicious) - len(legitimate) == 1
    
    def get_stats(self) -> Dict[str, any]:
        return {
            'legitimate_domains_count': len(self.legitimate_domains),
            'similarity_threshold': self.similarity_threshold
        }
