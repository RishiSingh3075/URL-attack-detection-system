"""
SQL Injection Detection Module

This module provides comprehensive detection capabilities for SQL injection attacks
in URL parameters, form data, and HTTP headers.

Detection Methods:
- Pattern-based detection using common SQL injection signatures
- Payload analysis with context-aware detection
- Boolean-based blind SQL injection detection
- Time-based blind SQL injection detection
- Union-based SQL injection detection
- Error-based SQL injection detection

Classes:
    SQLInjectionDetector: Main SQL injection detection engine
    SQLInjectionPattern: Pattern matching for SQL injection signatures
    PayloadAnalyzer: Advanced payload analysis and classification
"""

import re
import urllib.parse
import logging
from typing import List, Dict, Optional, Tuple, Set
from dataclasses import dataclass
from . import DetectionResult, AttackType, SeverityLevel


@dataclass
class SQLInjectionPattern:
    """
    SQL injection pattern definition.
    
    Attributes:
        pattern: Regular expression pattern
        attack_type: Type of SQL injection (union, boolean, time, error)
        severity: Severity level for this pattern
        description: Human-readable description
        database_types: Applicable database types
    """
    pattern: str
    attack_type: str
    severity: SeverityLevel
    description: str
    database_types: List[str] = None
    
    def __post_init__(self):
        if self.database_types is None:
            self.database_types = ["mysql", "postgresql", "mssql", "oracle", "sqlite"]


class SQLInjectionDetector:
    """
    SQL Injection attack detector.
    
    This class implements comprehensive SQL injection detection using
    multiple techniques including pattern matching, payload analysis,
    and context-aware detection.
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the SQL injection detector.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Detection settings
        self.confidence_threshold = self.config.get('confidence_threshold', 0.8)
        self.case_sensitive = self.config.get('case_sensitive', False)
        self.detect_blind = self.config.get('detect_blind', True)
        self.detect_time_based = self.config.get('detect_time_based', True)
        
        # Initialize detection patterns
        self.patterns = self._load_detection_patterns()
        
        # Compile regex patterns for performance
        self.compiled_patterns = []
        for pattern in self.patterns:
            flags = 0 if self.case_sensitive else re.IGNORECASE
            compiled = re.compile(pattern.pattern, flags)
            self.compiled_patterns.append((compiled, pattern))
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """
        Detect SQL injection attacks in a URL.
        
        Args:
            url: URL to analyze
            **kwargs: Additional context (method, headers, body)
            
        Returns:
            List of DetectionResult objects
        """
        results = []
        
        try:
            # Parse URL components
            parsed_url = urllib.parse.urlparse(url)
            query_params = urllib.parse.parse_qs(parsed_url.query)
            
            # Check query parameters
            for param_name, param_values in query_params.items():
                for param_value in param_values:
                    param_results = self._analyze_parameter(
                        param_name, param_value, url, "query"
                    )
                    results.extend(param_results)
            
            # Check POST body if available
            body = kwargs.get('body', '')
            if body:
                body_results = self._analyze_body(body, url)
                results.extend(body_results)
            
            # Check headers for SQL injection (rare but possible)
            headers = kwargs.get('headers', {})
            if headers:
                header_results = self._analyze_headers(headers, url)
                results.extend(header_results)
            
        except Exception as e:
            self.logger.error(f"Error detecting SQL injection in {url}: {e}")
        
        return results
    
    def _analyze_parameter(self, param_name: str, param_value: str, 
                          url: str, location: str) -> List[DetectionResult]:
        """Analyze a single parameter for SQL injection."""
        results = []
        
        # Decode URL-encoded values
        decoded_value = urllib.parse.unquote_plus(param_value)
        
        # Test both encoded and decoded values
        test_values = [param_value, decoded_value]
        
        for test_value in test_values:
            # Pattern-based detection
            pattern_results = self._pattern_detection(
                param_name, test_value, url, location
            )
            results.extend(pattern_results)
            
            # Advanced payload analysis
            payload_results = self._payload_analysis(
                param_name, test_value, url, location
            )
            results.extend(payload_results)
        
        return results
    
    def _pattern_detection(self, param_name: str, param_value: str,
                          url: str, location: str) -> List[DetectionResult]:
        """Detect SQL injection using pattern matching."""
        results = []
        
        for compiled_pattern, pattern_def in self.compiled_patterns:
            matches = compiled_pattern.finditer(param_value)
            
            for match in matches:
                confidence = self._calculate_pattern_confidence(
                    pattern_def, match.group(), param_value
                )
                
                if confidence >= self.confidence_threshold:
                    result = DetectionResult(
                        attack_type=AttackType.SQL_INJECTION,
                        severity=pattern_def.severity,
                        confidence=confidence,
                        url=url,
                        parameter=param_name,
                        payload=match.group(),
                        description=f"SQL injection detected: {pattern_def.description}",
                        evidence=f"Pattern match in {location} parameter '{param_name}': {match.group()}",
                        metadata={
                            'pattern_type': pattern_def.attack_type,
                            'database_types': pattern_def.database_types,
                            'location': location,
                            'match_start': match.start(),
                            'match_end': match.end(),
                        }
                    )
                    results.append(result)
        
        return results
    
    def _payload_analysis(self, param_name: str, param_value: str,
                         url: str, location: str) -> List[DetectionResult]:
        """Advanced payload analysis for SQL injection."""
        results = []
        
        # Check for SQL keywords
        sql_keywords = self._extract_sql_keywords(param_value)
        if sql_keywords:
            confidence = min(0.9, len(sql_keywords) * 0.3)
            
            if confidence >= self.confidence_threshold:
                result = DetectionResult(
                    attack_type=AttackType.SQL_INJECTION,
                    severity=SeverityLevel.HIGH,
                    confidence=confidence,
                    url=url,
                    parameter=param_name,
                    payload=param_value,
                    description="SQL injection detected via keyword analysis",
                    evidence=f"SQL keywords found: {', '.join(sql_keywords)}",
                    metadata={
                        'detection_method': 'keyword_analysis',
                        'sql_keywords': sql_keywords,
                        'location': location,
                    }
                )
                results.append(result)
        
        # Check for SQL comment patterns
        comment_results = self._detect_sql_comments(
            param_name, param_value, url, location
        )
        results.extend(comment_results)
        
        # Check for SQL string manipulation
        string_results = self._detect_string_manipulation(
            param_name, param_value, url, location
        )
        results.extend(string_results)
        
        return results
    
    def _analyze_body(self, body: str, url: str) -> List[DetectionResult]:
        """Analyze POST body for SQL injection."""
        results = []
        
        try:
            # Parse form data
            if 'application/x-www-form-urlencoded' in body or '=' in body:
                form_data = urllib.parse.parse_qs(body)
                for param_name, param_values in form_data.items():
                    for param_value in param_values:
                        param_results = self._analyze_parameter(
                            param_name, param_value, url, "body"
                        )
                        results.extend(param_results)
            
            # Check raw body content
            else:
                body_results = self._analyze_parameter(
                    "body", body, url, "body"
                )
                results.extend(body_results)
                
        except Exception as e:
            self.logger.error(f"Error analyzing body for SQL injection: {e}")
        
        return results
    
    def _analyze_headers(self, headers: Dict[str, str], url: str) -> List[DetectionResult]:
        """Analyze HTTP headers for SQL injection."""
        results = []
        
        # Headers that might contain user input
        suspicious_headers = [
            'user-agent', 'referer', 'x-forwarded-for',
            'x-real-ip', 'x-originating-ip', 'cookie'
        ]
        
        for header_name, header_value in headers.items():
            if header_name.lower() in suspicious_headers:
                header_results = self._analyze_parameter(
                    header_name, header_value, url, "header"
                )
                results.extend(header_results)
        
        return results
    
    def _load_detection_patterns(self) -> List[SQLInjectionPattern]:
        """Load SQL injection detection patterns."""
        patterns = [
            # Union-based injection patterns
            SQLInjectionPattern(
                pattern=r"(?i)\b(union\s+(?:all\s+)?select)\b",
                attack_type="union",
                severity=SeverityLevel.HIGH,
                description="Union-based SQL injection"
            ),
            
            # Boolean-based injection patterns
            SQLInjectionPattern(
                pattern=r"(?i)(\s|^)(and|or)\s+\d+\s*[=<>]\s*\d+",
                attack_type="boolean",
                severity=SeverityLevel.HIGH,
                description="Boolean-based SQL injection"
            ),
            
            # Comment-based injection
            SQLInjectionPattern(
                pattern=r"(--|#|/\*|\*/)",
                attack_type="comment",
                severity=SeverityLevel.MEDIUM,
                description="SQL comment injection"
            ),
            
            # Time-based injection patterns
            SQLInjectionPattern(
                pattern=r"(?i)\b(sleep|benchmark|waitfor|delay)\s*\(",
                attack_type="time_based",
                severity=SeverityLevel.HIGH,
                description="Time-based SQL injection"
            ),
            
            # Error-based injection
            SQLInjectionPattern(
                pattern=r"(?i)\b(extractvalue|updatexml|floor|exp)\s*\(",
                attack_type="error_based",
                severity=SeverityLevel.HIGH,
                description="Error-based SQL injection"
            ),
            
            # Stacked queries
            SQLInjectionPattern(
                pattern=r";\s*(insert|update|delete|drop|create|alter)\s+",
                attack_type="stacked",
                severity=SeverityLevel.CRITICAL,
                description="Stacked query SQL injection"
            ),
            
            # Information schema queries
            SQLInjectionPattern(
                pattern=r"(?i)\binformation_schema\b",
                attack_type="information_gathering",
                severity=SeverityLevel.HIGH,
                description="Information schema query"
            ),
            
            # Common SQL functions
            SQLInjectionPattern(
                pattern=r"(?i)\b(concat|substring|ascii|char|length|database|version|user)\s*\(",
                attack_type="function_based",
                severity=SeverityLevel.MEDIUM,
                description="SQL function-based injection"
            ),
        ]
        
        return patterns
    
    def _calculate_pattern_confidence(self, pattern_def: SQLInjectionPattern,
                                    match: str, full_value: str) -> float:
        """Calculate confidence score for a pattern match."""
        base_confidence = 0.7
        
        # Increase confidence for critical patterns
        if pattern_def.severity == SeverityLevel.CRITICAL:
            base_confidence = 0.9
        elif pattern_def.severity == SeverityLevel.HIGH:
            base_confidence = 0.8
        
        # Increase confidence for longer matches
        if len(match) > 10:
            base_confidence += 0.1
        
        # Increase confidence for multiple SQL keywords
        sql_keywords = self._extract_sql_keywords(full_value)
        if len(sql_keywords) > 2:
            base_confidence += 0.1
        
        # Decrease confidence for common false positives
        false_positive_patterns = ['select option', 'insert into table']
        for fp_pattern in false_positive_patterns:
            if fp_pattern.lower() in full_value.lower():
                base_confidence -= 0.3
        
        return min(1.0, max(0.0, base_confidence))
    
    def _extract_sql_keywords(self, value: str) -> List[str]:
        """Extract SQL keywords from a value."""
        sql_keywords = [
            'select', 'insert', 'update', 'delete', 'drop', 'create', 'alter',
            'union', 'join', 'where', 'having', 'group', 'order', 'by',
            'from', 'into', 'values', 'set', 'table', 'database', 'schema',
            'and', 'or', 'not', 'like', 'in', 'exists', 'between',
            'null', 'true', 'false', 'is', 'as', 'case', 'when', 'then'
        ]
        
        found_keywords = []
        value_lower = value.lower()
        
        for keyword in sql_keywords:
            if re.search(r'\b' + keyword + r'\b', value_lower):
                found_keywords.append(keyword)
        
        return found_keywords
    
    def _detect_sql_comments(self, param_name: str, param_value: str,
                           url: str, location: str) -> List[DetectionResult]:
        """Detect SQL comment-based injection."""
        results = []
        
        comment_patterns = [
            (r'--\s', 'MySQL/PostgreSQL line comment'),
            (r'#.*', 'MySQL hash comment'),
            (r'/\*.*?\*/', 'Multi-line comment'),
        ]
        
        for pattern, description in comment_patterns:
            if re.search(pattern, param_value, re.IGNORECASE | re.DOTALL):
                result = DetectionResult(
                    attack_type=AttackType.SQL_INJECTION,
                    severity=SeverityLevel.MEDIUM,
                    confidence=0.8,
                    url=url,
                    parameter=param_name,
                    payload=param_value,
                    description=f"SQL injection via {description}",
                    evidence=f"SQL comment pattern found in {location}",
                    metadata={
                        'detection_method': 'comment_analysis',
                        'comment_type': description,
                        'location': location,
                    }
                )
                results.append(result)
        
        return results
    
    def _detect_string_manipulation(self, param_name: str, param_value: str,
                                  url: str, location: str) -> List[DetectionResult]:
        """Detect SQL string manipulation attempts."""
        results = []
        
        # Check for quote manipulation
        single_quotes = param_value.count("'")
        double_quotes = param_value.count('"')
        
        if single_quotes > 2 or double_quotes > 2:
            confidence = min(0.9, (single_quotes + double_quotes) * 0.15)
            
            if confidence >= self.confidence_threshold:
                result = DetectionResult(
                    attack_type=AttackType.SQL_INJECTION,
                    severity=SeverityLevel.MEDIUM,
                    confidence=confidence,
                    url=url,
                    parameter=param_name,
                    payload=param_value,
                    description="Potential SQL injection via string manipulation",
                    evidence=f"Excessive quote usage: {single_quotes} single quotes, {double_quotes} double quotes",
                    metadata={
                        'detection_method': 'string_manipulation',
                        'single_quotes': single_quotes,
                        'double_quotes': double_quotes,
                        'location': location,
                    }
                )
                results.append(result)
        
        return results
    
    def get_stats(self) -> Dict[str, any]:
        """Get detector statistics."""
        return {
            'total_patterns': len(self.patterns),
            'compiled_patterns': len(self.compiled_patterns),
            'confidence_threshold': self.confidence_threshold,
            'case_sensitive': self.case_sensitive,
            'detect_blind': self.detect_blind,
            'detect_time_based': self.detect_time_based,
        }
    
    def update_config(self, config: Dict[str, any]):
        """Update detector configuration."""
        self.config.update(config)
        
        if 'confidence_threshold' in config:
            self.confidence_threshold = config['confidence_threshold']
        
        if 'case_sensitive' in config:
            self.case_sensitive = config['case_sensitive']
            # Recompile patterns with new case sensitivity
            self._recompile_patterns()
    
    def _recompile_patterns(self):
        """Recompile regex patterns with current settings."""
        self.compiled_patterns = []
        for pattern in self.patterns:
            flags = 0 if self.case_sensitive else re.IGNORECASE
            compiled = re.compile(pattern.pattern, flags)
            self.compiled_patterns.append((compiled, pattern))
