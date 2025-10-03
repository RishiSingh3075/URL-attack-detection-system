"""
Burp Suite Attack Simulator

This module simulates various web application security testing scenarios
that would typically be performed using Burp Suite Professional.

The simulator generates realistic attack patterns for:
- Proxy interception scenarios
- Active/Passive scanning results
- Intruder attack patterns
- Repeater request modifications
- Spider/Crawler discoveries
- Various web vulnerabilities

Classes:
    BurpSuiteSimulator: Main class for simulating Burp Suite functionality
    BurpRequest: Data class for HTTP requests
    BurpResponse: Data class for HTTP responses
    BurpVulnerability: Data class for vulnerability findings
"""

import random
import json
import time
import base64
import hashlib
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple, Any
from dataclasses import dataclass, asdict
from urllib.parse import urlparse, parse_qs, urlencode


@dataclass
class BurpRequest:
    """
    Data class representing an HTTP request captured by Burp Suite.
    
    Attributes:
        method: HTTP method (GET, POST, PUT, etc.)
        url: Target URL
        headers: HTTP headers dictionary
        body: Request body content
        timestamp: When the request was made
        source: Source of the request (proxy, scanner, intruder, etc.)
    """
    method: str
    url: str
    headers: Dict[str, str]
    body: str = ""
    timestamp: Optional[datetime] = None
    source: str = "proxy"


@dataclass
class BurpResponse:
    """
    Data class representing an HTTP response captured by Burp Suite.
    
    Attributes:
        status_code: HTTP status code
        headers: Response headers dictionary
        body: Response body content
        length: Content length in bytes
        time_ms: Response time in milliseconds
        timestamp: When the response was received
    """
    status_code: int
    headers: Dict[str, str]
    body: str
    length: int
    time_ms: int
    timestamp: Optional[datetime] = None


@dataclass
class BurpVulnerability:
    """
    Data class representing a vulnerability found by Burp Suite scanner.
    
    Attributes:
        name: Vulnerability name
        severity: Severity level (High, Medium, Low, Info)
        confidence: Confidence level (Certain, Firm, Tentative)
        url: Affected URL
        parameter: Affected parameter (if applicable)
        description: Detailed description
        evidence: Evidence of the vulnerability
        remediation: Recommended remediation
        cwe_id: Common Weakness Enumeration ID
        references: External references
    """
    name: str
    severity: str
    confidence: str
    url: str
    parameter: Optional[str] = None
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    cwe_id: Optional[int] = None
    references: List[str] = None


class BurpSuiteSimulator:
    """
    Burp Suite Attack Simulator for generating web application security test data.
    
    This class simulates various Burp Suite functionalities including proxy interception,
    active/passive scanning, intruder attacks, and vulnerability detection.
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the Burp Suite simulator.
        
        Args:
            config: Configuration dictionary for the simulator
        """
        self.config = config or {}
        self.project_file = self.config.get('project_file', 'data/burp_project.burp')
        
        # Common HTTP headers
        self.common_headers = {
            'User-Agent': [
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
                'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
            ],
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
        }
        
        # Vulnerability templates
        self.vulnerability_templates = {
            'sql_injection': {
                'name': 'SQL injection',
                'severity': 'High',
                'confidence': 'Certain',
                'cwe_id': 89,
                'description': 'SQL injection vulnerabilities arise when user-controllable data is incorporated into SQL queries in an unsafe manner.',
                'remediation': 'Use parameterized queries (prepared statements) or stored procedures.',
            },
            'xss_reflected': {
                'name': 'Cross-site scripting (reflected)',
                'severity': 'High', 
                'confidence': 'Certain',
                'cwe_id': 79,
                'description': 'Reflected XSS vulnerabilities arise when data is copied from a request and echoed into the application response in an unsafe way.',
                'remediation': 'Encode all user-controllable data on output using appropriate encoding for the output context.',
            },
            'xss_stored': {
                'name': 'Cross-site scripting (stored)',
                'severity': 'High',
                'confidence': 'Certain', 
                'cwe_id': 79,
                'description': 'Stored XSS vulnerabilities arise when user input is stored and later displayed to other users without proper encoding.',
                'remediation': 'Validate and encode all user input before storing and displaying.',
            },
            'csrf': {
                'name': 'Cross-site request forgery',
                'severity': 'Medium',
                'confidence': 'Firm',
                'cwe_id': 352,
                'description': 'Cross-site request forgery vulnerabilities arise when an application does not adequately verify that a request was intentionally provided by the user.',
                'remediation': 'Implement anti-CSRF tokens and validate the Referer header.',
            },
            'directory_traversal': {
                'name': 'Directory traversal',
                'severity': 'High',
                'confidence': 'Certain',
                'cwe_id': 22,
                'description': 'Directory traversal vulnerabilities arise when user-controllable data is used to access files and directories in an unsafe manner.',
                'remediation': 'Validate and sanitize all file path inputs and use a whitelist of allowed files.',
            },
        }
    
    def simulate_proxy_session(self, target_domains: List[str], duration_minutes: int = 60) -> Dict:
        """
        Simulate a Burp Proxy session with realistic HTTP traffic.
        
        Args:
            target_domains: List of target domain names
            duration_minutes: Duration of the proxy session
            
        Returns:
            Dictionary containing proxy session data
        """
        session_start = datetime.now()
        session_id = f"burp_proxy_{int(time.time())}"
        
        requests = []
        responses = []
        
        # Simulate realistic browsing patterns
        request_count = random.randint(50, 200)
        
        for i in range(request_count):
            domain = random.choice(target_domains)
            request = self._generate_http_request(domain)
            response = self._generate_http_response(request)
            
            requests.append(request)
            responses.append(response)
            
            # Simulate time between requests
            time.sleep(random.uniform(0.1, 2.0))
        
        session_data = {
            'session_id': session_id,
            'start_time': session_start.isoformat(),
            'duration_minutes': duration_minutes,
            'target_domains': target_domains,
            'requests_captured': len(requests),
            'responses_captured': len(responses),
            'requests': [asdict(req) for req in requests],
            'responses': [asdict(resp) for resp in responses],
            'statistics': self._calculate_proxy_statistics(requests, responses),
        }
        
        return session_data
    
    def simulate_active_scan(self, target_urls: List[str]) -> Dict:
        """
        Simulate a Burp Suite active security scan.
        
        Args:
            target_urls: List of URLs to scan
            
        Returns:
            Dictionary containing scan results
        """
        scan_start = datetime.now()
        scan_id = f"burp_active_scan_{int(time.time())}"
        
        vulnerabilities = []
        scan_details = {
            'requests_made': 0,
            'insertion_points_tested': 0,
            'payloads_sent': 0,
        }
        
        for url in target_urls:
            # Simulate scan phases for each URL
            url_vulns = self._scan_url_for_vulnerabilities(url)
            vulnerabilities.extend(url_vulns)
            
            # Update scan statistics
            scan_details['requests_made'] += random.randint(100, 500)
            scan_details['insertion_points_tested'] += random.randint(10, 50)
            scan_details['payloads_sent'] += random.randint(1000, 5000)
        
        scan_duration = datetime.now() - scan_start
        
        scan_results = {
            'scan_id': scan_id,
            'scan_type': 'active',
            'start_time': scan_start.isoformat(),
            'duration_seconds': scan_duration.total_seconds(),
            'target_urls': target_urls,
            'vulnerabilities_found': len(vulnerabilities),
            'vulnerabilities': [asdict(vuln) for vuln in vulnerabilities],
            'scan_details': scan_details,
            'severity_breakdown': self._calculate_severity_breakdown(vulnerabilities),
        }
        
        return scan_results
    
    def simulate_intruder_attack(self, target_url: str, attack_type: str = "sniper") -> Dict:
        """
        Simulate a Burp Intruder attack session.
        
        Args:
            target_url: Target URL for the attack
            attack_type: Type of attack (sniper, battering_ram, pitchfork, cluster_bomb)
            
        Returns:
            Dictionary containing intruder attack results
        """
        attack_start = datetime.now()
        attack_id = f"burp_intruder_{attack_type}_{int(time.time())}"
        
        # Generate payloads based on attack type
        payloads = self._generate_intruder_payloads(attack_type)
        
        # Simulate attack execution
        results = []
        for i, payload in enumerate(payloads):
            result = {
                'payload_number': i + 1,
                'payload': payload,
                'status_code': random.choice([200, 404, 500, 403, 401]),
                'length': random.randint(1000, 10000),
                'time_ms': random.randint(100, 5000),
                'error': random.choice([None, None, None, "Connection timeout", "HTTP error"]),
            }
            results.append(result)
        
        attack_duration = datetime.now() - attack_start
        
        attack_data = {
            'attack_id': attack_id,
            'attack_type': attack_type,
            'target_url': target_url,
            'start_time': attack_start.isoformat(),
            'duration_seconds': attack_duration.total_seconds(),
            'total_requests': len(payloads),
            'successful_requests': len([r for r in results if r['status_code'] == 200]),
            'failed_requests': len([r for r in results if r['error'] is not None]),
            'results': results,
            'statistics': self._calculate_intruder_statistics(results),
        }
        
        return attack_data
    
    def simulate_spider_crawl(self, target_domain: str, max_depth: int = 3) -> Dict:
        """
        Simulate a Burp Spider crawling session.
        
        Args:
            target_domain: Target domain to crawl
            max_depth: Maximum crawling depth
            
        Returns:
            Dictionary containing spider crawl results
        """
        crawl_start = datetime.now()
        crawl_id = f"burp_spider_{int(time.time())}"
        
        # Generate discovered URLs
        discovered_urls = self._generate_spider_urls(target_domain, max_depth)
        
        # Simulate crawl details
        crawl_details = {
            'urls_discovered': len(discovered_urls),
            'forms_found': random.randint(5, 20),
            'parameters_found': random.randint(10, 50),
            'directories_found': random.randint(5, 15),
            'files_found': random.randint(20, 100),
        }
        
        crawl_duration = datetime.now() - crawl_start
        
        spider_data = {
            'crawl_id': crawl_id,
            'target_domain': target_domain,
            'max_depth': max_depth,
            'start_time': crawl_start.isoformat(),
            'duration_seconds': crawl_duration.total_seconds(),
            'discovered_urls': discovered_urls,
            'crawl_details': crawl_details,
            'robots_txt': self._generate_robots_txt(),
            'sitemap_xml': f"http://{target_domain}/sitemap.xml",
        }
        
        return spider_data
    
    def _generate_http_request(self, domain: str) -> BurpRequest:
        """Generate a realistic HTTP request."""
        methods = ['GET', 'POST', 'PUT', 'DELETE']
        paths = [
            '/', '/login', '/search', '/products', '/admin', 
            '/api/users', '/dashboard', '/profile', '/settings'
        ]
        
        method = random.choice(methods)
        path = random.choice(paths)
        url = f"https://{domain}{path}"
        
        # Add query parameters for GET requests
        if method == 'GET' and random.random() < 0.6:
            params = {
                'id': str(random.randint(1, 1000)),
                'search': random.choice(['test', 'admin', 'user', 'product']),
                'page': str(random.randint(1, 10)),
            }
            url += '?' + urlencode(params)
        
        headers = {
            'Host': domain,
            'User-Agent': random.choice(self.common_headers['User-Agent']),
            'Accept': self.common_headers['Accept'],
            'Accept-Language': self.common_headers['Accept-Language'],
            'Accept-Encoding': self.common_headers['Accept-Encoding'],
        }
        
        # Add cookies
        if random.random() < 0.7:
            headers['Cookie'] = f"sessionid={self._generate_session_id()}; csrftoken={self._generate_csrf_token()}"
        
        body = ""
        if method == 'POST':
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
            body = urlencode({
                'username': random.choice(['admin', 'user', 'test']),
                'password': random.choice(['123456', 'password', 'admin']),
                'csrf_token': self._generate_csrf_token(),
            })
        
        return BurpRequest(
            method=method,
            url=url,
            headers=headers,
            body=body,
            timestamp=datetime.now(),
            source="proxy"
        )
    
    def _generate_http_response(self, request: BurpRequest) -> BurpResponse:
        """Generate a realistic HTTP response for a request."""
        status_codes = [200, 404, 500, 403, 401, 302]
        status_code = random.choice(status_codes)
        
        headers = {
            'Content-Type': random.choice([
                'text/html; charset=utf-8',
                'application/json',
                'text/css',
                'application/javascript',
            ]),
            'Server': random.choice(['Apache/2.4.41', 'nginx/1.18.0', 'IIS/10.0']),
            'Content-Length': str(random.randint(1000, 50000)),
        }
        
        if status_code == 302:
            headers['Location'] = '/login'
        
        body = self._generate_response_body(status_code, request.url)
        
        return BurpResponse(
            status_code=status_code,
            headers=headers,
            body=body,
            length=len(body),
            time_ms=random.randint(50, 2000),
            timestamp=datetime.now()
        )
    
    def _scan_url_for_vulnerabilities(self, url: str) -> List[BurpVulnerability]:
        """Simulate vulnerability scanning for a specific URL."""
        vulnerabilities = []
        
        # Randomly determine if vulnerabilities are found
        vuln_types = list(self.vulnerability_templates.keys())
        found_vulns = random.sample(vuln_types, random.randint(0, 3))
        
        for vuln_type in found_vulns:
            template = self.vulnerability_templates[vuln_type]
            
            vuln = BurpVulnerability(
                name=template['name'],
                severity=template['severity'],
                confidence=random.choice(['Certain', 'Firm', 'Tentative']),
                url=url,
                parameter=self._extract_random_parameter(url),
                description=template['description'],
                evidence=self._generate_vulnerability_evidence(vuln_type),
                remediation=template['remediation'],
                cwe_id=template['cwe_id'],
                references=[f"https://cwe.mitre.org/data/definitions/{template['cwe_id']}.html"]
            )
            
            vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _generate_intruder_payloads(self, attack_type: str) -> List[str]:
        """Generate payloads for Burp Intruder attacks."""
        base_payloads = [
            "admin", "root", "test", "guest", "user",
            "password", "123456", "admin123", "qwerty",
            "' OR 1=1--", "' UNION SELECT NULL--", "<script>alert(1)</script>",
            "../../../etc/passwd", "../../../../windows/system32/config/sam",
            "{{7*7}}", "${7*7}", "<%=7*7%>",
        ]
        
        if attack_type == "sniper":
            return base_payloads[:20]
        elif attack_type == "battering_ram":
            return base_payloads[:10]
        elif attack_type == "pitchfork":
            return base_payloads[:15]
        else:  # cluster_bomb
            return base_payloads
    
    def _generate_spider_urls(self, domain: str, max_depth: int) -> List[str]:
        """Generate URLs that would be discovered by spider crawling."""
        base_urls = [
            f"https://{domain}/",
            f"https://{domain}/about",
            f"https://{domain}/contact",
            f"https://{domain}/login",
            f"https://{domain}/register",
            f"https://{domain}/products",
            f"https://{domain}/admin",
            f"https://{domain}/api",
        ]
        
        # Add depth-based URLs
        for depth in range(1, max_depth + 1):
            for i in range(5):
                base_urls.append(f"https://{domain}/level{depth}/page{i}")
        
        return base_urls
    
    def _calculate_proxy_statistics(self, requests: List[BurpRequest], 
                                  responses: List[BurpResponse]) -> Dict:
        """Calculate statistics for proxy session."""
        return {
            'total_requests': len(requests),
            'total_responses': len(responses),
            'methods_used': list(set(req.method for req in requests)),
            'status_codes': list(set(resp.status_code for resp in responses)),
            'domains_accessed': list(set(urlparse(req.url).netloc for req in requests)),
            'average_response_time': sum(resp.time_ms for resp in responses) / len(responses) if responses else 0,
        }
    
    def _calculate_severity_breakdown(self, vulnerabilities: List[BurpVulnerability]) -> Dict:
        """Calculate vulnerability severity breakdown."""
        breakdown = {'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
        for vuln in vulnerabilities:
            breakdown[vuln.severity] = breakdown.get(vuln.severity, 0) + 1
        return breakdown
    
    def _calculate_intruder_statistics(self, results: List[Dict]) -> Dict:
        """Calculate statistics for intruder attack."""
        status_codes = {}
        for result in results:
            code = result['status_code']
            status_codes[code] = status_codes.get(code, 0) + 1
        
        return {
            'status_code_breakdown': status_codes,
            'average_response_time': sum(r['time_ms'] for r in results) / len(results),
            'min_response_time': min(r['time_ms'] for r in results),
            'max_response_time': max(r['time_ms'] for r in results),
            'errors': len([r for r in results if r['error'] is not None]),
        }
    
    def _generate_session_id(self) -> str:
        """Generate a realistic session ID."""
        return hashlib.md5(str(time.time()).encode()).hexdigest()[:16]
    
    def _generate_csrf_token(self) -> str:
        """Generate a CSRF token."""
        return hashlib.sha256(str(time.time()).encode()).hexdigest()[:32]
    
    def _generate_response_body(self, status_code: int, url: str) -> str:
        """Generate response body content."""
        if status_code == 200:
            return f"<html><head><title>Page Response</title></head><body><h1>Welcome</h1><p>Content for {url}</p></body></html>"
        elif status_code == 404:
            return "<html><head><title>404 Not Found</title></head><body><h1>Page Not Found</h1></body></html>"
        elif status_code == 500:
            return "<html><head><title>Internal Server Error</title></head><body><h1>Server Error</h1></body></html>"
        else:
            return f"<html><head><title>HTTP {status_code}</title></head><body><h1>HTTP {status_code}</h1></body></html>"
    
    def _extract_random_parameter(self, url: str) -> Optional[str]:
        """Extract a random parameter from URL or return a common parameter name."""
        try:
            parsed = urlparse(url)
            params = list(parse_qs(parsed.query).keys())
            return random.choice(params) if params else random.choice(['id', 'search', 'user', 'page'])
        except Exception:
            return 'id'
    
    def _generate_vulnerability_evidence(self, vuln_type: str) -> str:
        """Generate evidence for a vulnerability type."""
        evidence_templates = {
            'sql_injection': "Error message: 'You have an error in your SQL syntax'",
            'xss_reflected': "Payload <script>alert(1)</script> was reflected in response",
            'xss_stored': "Stored payload executed on subsequent page load",
            'csrf': "Request successful without CSRF token validation",
            'directory_traversal': "File contents of /etc/passwd retrieved",
        }
        
        return evidence_templates.get(vuln_type, "Evidence of vulnerability detected")
    
    def _generate_robots_txt(self) -> List[str]:
        """Generate robots.txt entries."""
        return [
            "User-agent: *",
            "Disallow: /admin/",
            "Disallow: /private/",
            "Disallow: /tmp/",
            "Allow: /public/",
        ]


def main():
    """
    Main function for running Burp Suite simulator as a standalone script.
    """
    simulator = BurpSuiteSimulator()
    
    # Example usage
    target_domains = ["testsite.com", "example.org", "demo.app"]
    target_urls = [
        "https://testsite.com/login",
        "https://testsite.com/search?q=test",
        "https://example.org/admin",
    ]
    
    # Simulate proxy session
    proxy_session = simulator.simulate_proxy_session(target_domains, duration_minutes=30)
    print(f"Simulated proxy session: {proxy_session['session_id']}")
    
    # Simulate active scan
    scan_results = simulator.simulate_active_scan(target_urls)
    print(f"Active scan found {scan_results['vulnerabilities_found']} vulnerabilities")
    
    # Simulate intruder attack
    intruder_results = simulator.simulate_intruder_attack(target_urls[0], "sniper")
    print(f"Intruder attack completed: {intruder_results['total_requests']} requests")
    
    # Simulate spider crawl
    spider_results = simulator.simulate_spider_crawl("testsite.com", max_depth=2)
    print(f"Spider discovered {spider_results['crawl_details']['urls_discovered']} URLs")


if __name__ == "__main__":
    main()
