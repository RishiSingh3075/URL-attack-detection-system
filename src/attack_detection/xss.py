"""
Cross-Site Scripting (XSS) Detection Module

This module provides comprehensive detection capabilities for XSS attacks
including reflected, stored, and DOM-based XSS vulnerabilities.

Detection Methods:
- HTML tag and attribute injection detection
- JavaScript event handler injection
- Script tag injection patterns
- HTML entity encoding bypass detection
- Context-aware XSS detection (HTML, attribute, JavaScript, CSS)
- DOM-based XSS pattern recognition

Classes:
    XSSDetector: Main XSS detection engine
    XSSPattern: Pattern definition for XSS signatures
    ContextAnalyzer: Context-aware XSS detection
"""

import re
import html
import urllib.parse
import logging
from typing import List, Dict, Optional, Tuple, Set
from dataclasses import dataclass
from enum import Enum
from . import DetectionResult, AttackType, SeverityLevel


class XSSContext(Enum):
    """XSS injection contexts."""
    HTML = "html"
    ATTRIBUTE = "attribute"
    SCRIPT = "script"
    STYLE = "style"
    URL = "url"
    JSON = "json"
    UNKNOWN = "unknown"


@dataclass
class XSSPattern:
    """
    XSS pattern definition.
    
    Attributes:
        pattern: Regular expression pattern
        context: XSS context where this pattern applies
        severity: Severity level for this pattern
        description: Human-readable description
        bypass_technique: WAF bypass technique (if applicable)
    """
    pattern: str
    context: XSSContext
    severity: SeverityLevel
    description: str
    bypass_technique: Optional[str] = None


class XSSDetector:
    """
    Cross-Site Scripting (XSS) attack detector.
    
    This class implements comprehensive XSS detection using multiple
    techniques including pattern matching, context analysis, and
    encoding detection.
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the XSS detector.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Detection settings
        self.confidence_threshold = self.config.get('confidence_threshold', 0.75)
        self.detect_encoded = self.config.get('detect_encoded', True)
        self.detect_dom_xss = self.config.get('detect_dom_xss', True)
        self.check_all_contexts = self.config.get('check_all_contexts', True)
        
        # Initialize detection patterns
        self.patterns = self._load_detection_patterns()
        
        # Compile regex patterns for performance
        self.compiled_patterns = []
        for pattern in self.patterns:
            compiled = re.compile(pattern.pattern, re.IGNORECASE | re.DOTALL)
            self.compiled_patterns.append((compiled, pattern))
        
        # HTML tags and attributes commonly used for XSS
        self.dangerous_tags = {
            'script', 'iframe', 'object', 'embed', 'form', 'input',
            'textarea', 'select', 'button', 'link', 'meta', 'base',
            'svg', 'math', 'details', 'marquee', 'bgsound', 'applet'
        }
        
        self.dangerous_attributes = {
            'onload', 'onerror', 'onclick', 'onmouseover', 'onmouseout',
            'onfocus', 'onblur', 'onsubmit', 'onchange', 'onkeyup',
            'onkeydown', 'onkeypress', 'href', 'src', 'action',
            'formaction', 'background', 'poster', 'autofocus'
        }
    
    def detect(self, url: str, **kwargs) -> List[DetectionResult]:
        """
        Detect XSS attacks in a URL.
        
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
            
            # Check fragment (for DOM-based XSS)
            if parsed_url.fragment and self.detect_dom_xss:
                fragment_results = self._analyze_parameter(
                    "fragment", parsed_url.fragment, url, "fragment"
                )
                results.extend(fragment_results)
            
            # Check POST body if available
            body = kwargs.get('body', '')
            if body:
                body_results = self._analyze_body(body, url)
                results.extend(body_results)
            
            # Check headers for XSS (rare but possible)
            headers = kwargs.get('headers', {})
            if headers:
                header_results = self._analyze_headers(headers, url)
                results.extend(header_results)
            
        except Exception as e:
            self.logger.error(f"Error detecting XSS in {url}: {e}")
        
        return results
    
    def _analyze_parameter(self, param_name: str, param_value: str,
                          url: str, location: str) -> List[DetectionResult]:
        """Analyze a single parameter for XSS."""
        results = []
        
        # Create list of values to test
        test_values = [param_value]
        
        # Add URL-decoded version
        if self.detect_encoded:
            decoded_value = urllib.parse.unquote_plus(param_value)
            if decoded_value != param_value:
                test_values.append(decoded_value)
            
            # Add HTML-decoded version
            html_decoded = html.unescape(param_value)
            if html_decoded != param_value:
                test_values.append(html_decoded)
        
        for test_value in test_values:
            # Pattern-based detection
            pattern_results = self._pattern_detection(
                param_name, test_value, url, location
            )
            results.extend(pattern_results)
            
            # Context-aware detection
            context_results = self._context_detection(
                param_name, test_value, url, location
            )
            results.extend(context_results)
            
            # Tag and attribute detection
            tag_results = self._tag_attribute_detection(
                param_name, test_value, url, location
            )
            results.extend(tag_results)
        
        return results
    
    def _pattern_detection(self, param_name: str, param_value: str,
                          url: str, location: str) -> List[DetectionResult]:
        """Detect XSS using pattern matching."""
        results = []
        
        for compiled_pattern, pattern_def in self.compiled_patterns:
            matches = compiled_pattern.finditer(param_value)
            
            for match in matches:
                confidence = self._calculate_pattern_confidence(
                    pattern_def, match.group(), param_value
                )
                
                if confidence >= self.confidence_threshold:
                    result = DetectionResult(
                        attack_type=AttackType.XSS,
                        severity=pattern_def.severity,
                        confidence=confidence,
                        url=url,
                        parameter=param_name,
                        payload=match.group(),
                        description=f"XSS detected: {pattern_def.description}",
                        evidence=f"Pattern match in {location} parameter '{param_name}': {match.group()}",
                        metadata={
                            'context': pattern_def.context.value,
                            'bypass_technique': pattern_def.bypass_technique,
                            'location': location,
                            'match_start': match.start(),
                            'match_end': match.end(),
                        }
                    )
                    results.append(result)
        
        return results
    
    def _context_detection(self, param_name: str, param_value: str,
                          url: str, location: str) -> List[DetectionResult]:
        """Context-aware XSS detection."""
        results = []
        
        # Detect context based on content
        context = self._determine_context(param_value)
        
        if context != XSSContext.UNKNOWN:
            # Apply context-specific detection rules
            context_results = self._apply_context_rules(
                param_name, param_value, url, location, context
            )
            results.extend(context_results)
        
        return results
    
    def _tag_attribute_detection(self, param_name: str, param_value: str,
                               url: str, location: str) -> List[DetectionResult]:
        """Detect dangerous HTML tags and attributes."""
        results = []
        
        # Check for dangerous HTML tags
        tag_matches = re.finditer(r'<(\w+)(?:\s|>|/>)', param_value, re.IGNORECASE)
        for match in tag_matches:
            tag_name = match.group(1).lower()
            if tag_name in self.dangerous_tags:
                confidence = 0.8 if tag_name == 'script' else 0.7
                
                if confidence >= self.confidence_threshold:
                    result = DetectionResult(
                        attack_type=AttackType.XSS,
                        severity=SeverityLevel.HIGH,
                        confidence=confidence,
                        url=url,
                        parameter=param_name,
                        payload=match.group(),
                        description=f"Dangerous HTML tag detected: {tag_name}",
                        evidence=f"HTML tag '{tag_name}' found in {location}",
                        metadata={
                            'detection_method': 'tag_detection',
                            'tag_name': tag_name,
                            'location': location,
                        }
                    )
                    results.append(result)
        
        # Check for dangerous attributes
        attr_matches = re.finditer(r'\b(\w+)\s*=\s*["\']?([^"\'>\s]*)', param_value, re.IGNORECASE)
        for match in attr_matches:
            attr_name = match.group(1).lower()
            attr_value = match.group(2)
            
            if attr_name in self.dangerous_attributes:
                confidence = self._calculate_attribute_confidence(attr_name, attr_value)
                
                if confidence >= self.confidence_threshold:
                    result = DetectionResult(
                        attack_type=AttackType.XSS,
                        severity=SeverityLevel.MEDIUM,
                        confidence=confidence,
                        url=url,
                        parameter=param_name,
                        payload=match.group(),
                        description=f"Dangerous HTML attribute detected: {attr_name}",
                        evidence=f"Attribute '{attr_name}' with value '{attr_value}' found in {location}",
                        metadata={
                            'detection_method': 'attribute_detection',
                            'attribute_name': attr_name,
                            'attribute_value': attr_value,
                            'location': location,
                        }
                    )
                    results.append(result)
        
        return results
    
    def _analyze_body(self, body: str, url: str) -> List[DetectionResult]:
        """Analyze POST body for XSS."""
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
            self.logger.error(f"Error analyzing body for XSS: {e}")
        
        return results
    
    def _analyze_headers(self, headers: Dict[str, str], url: str) -> List[DetectionResult]:
        """Analyze HTTP headers for XSS."""
        results = []
        
        # Headers that might be reflected in response
        reflective_headers = [
            'user-agent', 'referer', 'x-forwarded-for',
            'x-real-ip', 'x-originating-ip'
        ]
        
        for header_name, header_value in headers.items():
            if header_name.lower() in reflective_headers:
                header_results = self._analyze_parameter(
                    header_name, header_value, url, "header"
                )
                results.extend(header_results)
        
        return results
    
    def _load_detection_patterns(self) -> List[XSSPattern]:
        """Load XSS detection patterns."""
        patterns = [
            # Basic script tags
            XSSPattern(
                pattern=r'<script[^>]*>.*?</script>',
                context=XSSContext.HTML,
                severity=SeverityLevel.HIGH,
                description="Script tag injection"
            ),
            
            # Event handlers
            XSSPattern(
                pattern=r'\bon\w+\s*=\s*["\']?[^"\'>\s]*["\']?',
                context=XSSContext.ATTRIBUTE,
                severity=SeverityLevel.HIGH,
                description="Event handler injection"
            ),
            
            # JavaScript protocol
            XSSPattern(
                pattern=r'javascript\s*:',
                context=XSSContext.URL,
                severity=SeverityLevel.MEDIUM,
                description="JavaScript protocol injection"
            ),
            
            # Data protocol with script
            XSSPattern(
                pattern=r'data\s*:\s*text/html',
                context=XSSContext.URL,
                severity=SeverityLevel.HIGH,
                description="Data protocol HTML injection"
            ),
            
            # Expression() CSS injection
            XSSPattern(
                pattern=r'expression\s*\(',
                context=XSSContext.STYLE,
                severity=SeverityLevel.MEDIUM,
                description="CSS expression injection"
            ),
            
            # SVG script injection
            XSSPattern(
                pattern=r'<svg[^>]*>.*?<script',
                context=XSSContext.HTML,
                severity=SeverityLevel.HIGH,
                description="SVG script injection"
            ),
            
            # Iframe injection
            XSSPattern(
                pattern=r'<iframe[^>]*src\s*=',
                context=XSSContext.HTML,
                severity=SeverityLevel.HIGH,
                description="Iframe source injection"
            ),
            
            # Object/embed injection
            XSSPattern(
                pattern=r'<(object|embed)[^>]*>',
                context=XSSContext.HTML,
                severity=SeverityLevel.MEDIUM,
                description="Object/embed tag injection"
            ),
            
            # Meta refresh injection
            XSSPattern(
                pattern=r'<meta[^>]*http-equiv\s*=\s*["\']?refresh',
                context=XSSContext.HTML,
                severity=SeverityLevel.MEDIUM,
                description="Meta refresh injection"
            ),
            
            # Base href injection
            XSSPattern(
                pattern=r'<base[^>]*href\s*=',
                context=XSSContext.HTML,
                severity=SeverityLevel.MEDIUM,
                description="Base href injection"
            ),
            
            # Form action injection
            XSSPattern(
                pattern=r'<form[^>]*action\s*=\s*["\']?javascript:',
                context=XSSContext.HTML,
                severity=SeverityLevel.HIGH,
                description="Form action JavaScript injection"
            ),
            
            # Comment-based XSS
            XSSPattern(
                pattern=r'<!--.*?<script',
                context=XSSContext.HTML,
                severity=SeverityLevel.MEDIUM,
                description="Comment-based script injection"
            ),
        ]
        
        return patterns
    
    def _determine_context(self, value: str) -> XSSContext:
        """Determine the likely context of the value."""
        value_lower = value.lower()
        
        # Check for HTML content
        if re.search(r'<[^>]+>', value):
            return XSSContext.HTML
        
        # Check for JavaScript content
        if any(keyword in value_lower for keyword in ['function', 'var ', 'let ', 'const ', 'alert(', 'console.']):
            return XSSContext.SCRIPT
        
        # Check for CSS content
        if any(keyword in value_lower for keyword in ['style=', 'background:', 'color:', 'font-']):
            return XSSContext.STYLE
        
        # Check for URL content
        if re.search(r'^https?://', value_lower) or 'javascript:' in value_lower:
            return XSSContext.URL
        
        # Check for JSON content
        if value.strip().startswith(('{', '[')) and value.strip().endswith(('}', ']')):
            return XSSContext.JSON
        
        return XSSContext.UNKNOWN
    
    def _apply_context_rules(self, param_name: str, param_value: str,
                           url: str, location: str, context: XSSContext) -> List[DetectionResult]:
        """Apply context-specific detection rules."""
        results = []
        
        if context == XSSContext.SCRIPT:
            # Look for script breaking characters
            if any(char in param_value for char in ['</script>', '\'', '"', ';', '{', '}']):
                result = DetectionResult(
                    attack_type=AttackType.XSS,
                    severity=SeverityLevel.HIGH,
                    confidence=0.85,
                    url=url,
                    parameter=param_name,
                    payload=param_value,
                    description="Script context XSS detected",
                    evidence=f"Script breaking characters found in {location}",
                    metadata={
                        'context': context.value,
                        'detection_method': 'context_analysis',
                        'location': location,
                    }
                )
                results.append(result)
        
        elif context == XSSContext.ATTRIBUTE:
            # Look for attribute breaking characters
            if any(char in param_value for char in ['"', "'", '>', '<', 'on']):
                result = DetectionResult(
                    attack_type=AttackType.XSS,
                    severity=SeverityLevel.MEDIUM,
                    confidence=0.75,
                    url=url,
                    parameter=param_name,
                    payload=param_value,
                    description="Attribute context XSS detected",
                    evidence=f"Attribute breaking characters found in {location}",
                    metadata={
                        'context': context.value,
                        'detection_method': 'context_analysis',
                        'location': location,
                    }
                )
                results.append(result)
        
        return results
    
    def _calculate_pattern_confidence(self, pattern_def: XSSPattern,
                                    match: str, full_value: str) -> float:
        """Calculate confidence score for a pattern match."""
        base_confidence = 0.7
        
        # Increase confidence for high severity patterns
        if pattern_def.severity == SeverityLevel.HIGH:
            base_confidence = 0.85
        elif pattern_def.severity == SeverityLevel.CRITICAL:
            base_confidence = 0.9
        
        # Increase confidence for longer matches
        if len(match) > 20:
            base_confidence += 0.1
        
        # Increase confidence for multiple XSS indicators
        xss_indicators = ['script', 'alert', 'javascript:', 'onerror', 'onload']
        found_indicators = sum(1 for indicator in xss_indicators if indicator.lower() in full_value.lower())
        if found_indicators > 1:
            base_confidence += found_indicators * 0.05
        
        # Decrease confidence for common false positives
        false_positive_patterns = ['<script src="', '<script type="text/']
        for fp_pattern in false_positive_patterns:
            if fp_pattern.lower() in full_value.lower():
                base_confidence -= 0.2
        
        return min(1.0, max(0.0, base_confidence))
    
    def _calculate_attribute_confidence(self, attr_name: str, attr_value: str) -> float:
        """Calculate confidence for dangerous attribute detection."""
        base_confidence = 0.6
        
        # High confidence for event handlers with suspicious content
        if attr_name.startswith('on') and any(keyword in attr_value.lower() 
                                             for keyword in ['alert', 'eval', 'document', 'window']):
            base_confidence = 0.9
        
        # Medium confidence for href/src with javascript
        elif attr_name in ['href', 'src'] and 'javascript:' in attr_value.lower():
            base_confidence = 0.8
        
        # Lower confidence for empty or simple values
        elif len(attr_value.strip()) < 3:
            base_confidence = 0.4
        
        return base_confidence
    
    def get_stats(self) -> Dict[str, any]:
        """Get detector statistics."""
        return {
            'total_patterns': len(self.patterns),
            'compiled_patterns': len(self.compiled_patterns),
            'confidence_threshold': self.confidence_threshold,
            'detect_encoded': self.detect_encoded,
            'detect_dom_xss': self.detect_dom_xss,
            'check_all_contexts': self.check_all_contexts,
            'dangerous_tags_count': len(self.dangerous_tags),
            'dangerous_attributes_count': len(self.dangerous_attributes),
        }
    
    def update_config(self, config: Dict[str, any]):
        """Update detector configuration."""
        self.config.update(config)
        
        if 'confidence_threshold' in config:
            self.confidence_threshold = config['confidence_threshold']
        
        if 'detect_encoded' in config:
            self.detect_encoded = config['detect_encoded']
        
        if 'detect_dom_xss' in config:
            self.detect_dom_xss = config['detect_dom_xss']
