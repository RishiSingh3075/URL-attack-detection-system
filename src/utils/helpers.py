"""
Helper Utilities Module

This module provides various helper functions and utilities used across
the URL Attack Detection System.

Classes:
    ConfigManager: Configuration management and validation
    DataHelpers: Data processing and validation utilities
    URLProcessor: URL parsing and manipulation utilities
    IPAnalyzer: IP address analysis and geolocation
"""

import re
import yaml
import json
import ipaddress
import socket
import urllib.parse
from typing import Dict, Any, List, Optional, Tuple, Union
from pathlib import Path
import logging


class ConfigManager:
    """
    Configuration management and validation utilities.
    """
    
    def __init__(self, config_file: str = None):
        """
        Initialize the configuration manager.
        
        Args:
            config_file: Path to configuration file
        """
        self.config_file = config_file
        self.config = {}
        self.logger = logging.getLogger(__name__)
        
        if config_file:
            self.load_config(config_file)
    
    def load_config(self, config_file: str) -> Dict[str, Any]:
        """
        Load configuration from file.
        
        Args:
            config_file: Path to configuration file
            
        Returns:
            Configuration dictionary
        """
        try:
            config_path = Path(config_file)
            
            if not config_path.exists():
                self.logger.warning(f"Configuration file not found: {config_file}")
                return {}
            
            with open(config_path, 'r', encoding='utf-8') as f:
                if config_path.suffix.lower() in ['.yaml', '.yml']:
                    self.config = yaml.safe_load(f) or {}
                elif config_path.suffix.lower() == '.json':
                    self.config = json.load(f) or {}
                else:
                    self.logger.error(f"Unsupported config file format: {config_path.suffix}")
                    return {}
            
            self.logger.info(f"Loaded configuration from {config_file}")
            return self.config
            
        except Exception as e:
            self.logger.error(f"Error loading configuration from {config_file}: {e}")
            return {}
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get configuration value with dot notation support.
        
        Args:
            key: Configuration key (supports dot notation)
            default: Default value if key not found
            
        Returns:
            Configuration value or default
        """
        keys = key.split('.')
        value = self.config
        
        try:
            for k in keys:
                value = value[k]
            return value
        except (KeyError, TypeError):
            return default
    
    def set(self, key: str, value: Any):
        """
        Set configuration value with dot notation support.
        
        Args:
            key: Configuration key (supports dot notation)
            value: Value to set
        """
        keys = key.split('.')
        config = self.config
        
        # Navigate to parent dictionary
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        
        # Set value
        config[keys[-1]] = value
    
    def validate_config(self, schema: Dict[str, Any]) -> List[str]:
        """
        Validate configuration against schema.
        
        Args:
            schema: Validation schema
            
        Returns:
            List of validation errors
        """
        errors = []
        
        def validate_recursive(config_section, schema_section, path=""):
            for key, expected_type in schema_section.items():
                current_path = f"{path}.{key}" if path else key
                
                if key not in config_section:
                    errors.append(f"Missing required config: {current_path}")
                    continue
                
                value = config_section[key]
                
                if isinstance(expected_type, dict):
                    if not isinstance(value, dict):
                        errors.append(f"Config {current_path} should be a dictionary")
                    else:
                        validate_recursive(value, expected_type, current_path)
                elif not isinstance(value, expected_type):
                    errors.append(f"Config {current_path} should be of type {expected_type.__name__}")
        
        validate_recursive(self.config, schema)
        return errors
    
    def save_config(self, output_file: str = None):
        """
        Save configuration to file.
        
        Args:
            output_file: Output file path (defaults to loaded config file)
        """
        output_file = output_file or self.config_file
        
        if not output_file:
            raise ValueError("No output file specified")
        
        output_path = Path(output_file)
        
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                if output_path.suffix.lower() in ['.yaml', '.yml']:
                    yaml.dump(self.config, f, default_flow_style=False, indent=2)
                elif output_path.suffix.lower() == '.json':
                    json.dump(self.config, f, indent=2)
                else:
                    raise ValueError(f"Unsupported output format: {output_path.suffix}")
            
            self.logger.info(f"Saved configuration to {output_file}")
            
        except Exception as e:
            self.logger.error(f"Error saving configuration to {output_file}: {e}")
            raise


class DataHelpers:
    """
    Data processing and validation utilities.
    """
    
    @staticmethod
    def validate_ip_address(ip: str) -> bool:
        """
        Validate IP address format.
        
        Args:
            ip: IP address string
            
        Returns:
            True if valid IP address
        """
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def validate_url(url: str) -> bool:
        """
        Validate URL format.
        
        Args:
            url: URL string
            
        Returns:
            True if valid URL
        """
        try:
            result = urllib.parse.urlparse(url)
            return all([result.scheme, result.netloc])
        except Exception:
            return False
    
    @staticmethod
    def sanitize_string(text: str, max_length: int = 1000) -> str:
        """
        Sanitize string for safe processing.
        
        Args:
            text: Input string
            max_length: Maximum allowed length
            
        Returns:
            Sanitized string
        """
        if not isinstance(text, str):
            text = str(text)
        
        # Remove control characters
        text = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', text)
        
        # Limit length
        if len(text) > max_length:
            text = text[:max_length] + "..."
        
        return text.strip()
    
    @staticmethod
    def extract_domain(url: str) -> Optional[str]:
        """
        Extract domain from URL.
        
        Args:
            url: URL string
            
        Returns:
            Domain name or None
        """
        try:
            parsed = urllib.parse.urlparse(url)
            return parsed.netloc.lower()
        except Exception:
            return None
    
    @staticmethod
    def normalize_attack_type(attack_type: str) -> str:
        """
        Normalize attack type string.
        
        Args:
            attack_type: Attack type string
            
        Returns:
            Normalized attack type
        """
        # Convert to lowercase and replace spaces/hyphens with underscores
        normalized = attack_type.lower().replace(' ', '_').replace('-', '_')
        
        # Common normalizations
        normalizations = {
            'sql_inject': 'sql_injection',
            'sqli': 'sql_injection',
            'cross_site_scripting': 'xss',
            'path_traversal': 'directory_traversal',
            'cmd_injection': 'command_injection',
            'file_inclusion': 'lfi_rfi',
        }
        
        return normalizations.get(normalized, normalized)
    
    @staticmethod
    def calculate_similarity(str1: str, str2: str) -> float:
        """
        Calculate similarity between two strings.
        
        Args:
            str1: First string
            str2: Second string
            
        Returns:
            Similarity score (0.0 to 1.0)
        """
        import difflib
        return difflib.SequenceMatcher(None, str1.lower(), str2.lower()).ratio()
    
    @staticmethod
    def parse_user_agent(user_agent: str) -> Dict[str, str]:
        """
        Parse user agent string to extract browser and OS information.
        
        Args:
            user_agent: User agent string
            
        Returns:
            Dictionary with browser and OS information
        """
        ua_info = {
            'browser': 'unknown',
            'version': 'unknown',
            'os': 'unknown',
            'device': 'unknown'
        }
        
        if not user_agent:
            return ua_info
        
        ua_lower = user_agent.lower()
        
        # Browser detection
        if 'chrome' in ua_lower and 'chromium' not in ua_lower:
            ua_info['browser'] = 'chrome'
        elif 'firefox' in ua_lower:
            ua_info['browser'] = 'firefox'
        elif 'safari' in ua_lower and 'chrome' not in ua_lower:
            ua_info['browser'] = 'safari'
        elif 'edge' in ua_lower:
            ua_info['browser'] = 'edge'
        elif 'opera' in ua_lower:
            ua_info['browser'] = 'opera'
        elif 'msie' in ua_lower or 'trident' in ua_lower:
            ua_info['browser'] = 'internet_explorer'
        
        # OS detection
        if 'windows' in ua_lower:
            ua_info['os'] = 'windows'
        elif 'mac os' in ua_lower or 'macos' in ua_lower:
            ua_info['os'] = 'macos'
        elif 'linux' in ua_lower:
            ua_info['os'] = 'linux'
        elif 'android' in ua_lower:
            ua_info['os'] = 'android'
        elif 'ios' in ua_lower or 'iphone' in ua_lower or 'ipad' in ua_lower:
            ua_info['os'] = 'ios'
        
        # Device detection
        if 'mobile' in ua_lower or 'phone' in ua_lower:
            ua_info['device'] = 'mobile'
        elif 'tablet' in ua_lower or 'ipad' in ua_lower:
            ua_info['device'] = 'tablet'
        else:
            ua_info['device'] = 'desktop'
        
        return ua_info


class URLProcessor:
    """
    URL parsing and manipulation utilities.
    """
    
    @staticmethod
    def parse_url(url: str) -> Dict[str, str]:
        """
        Parse URL into components.
        
        Args:
            url: URL string
            
        Returns:
            Dictionary with URL components
        """
        try:
            parsed = urllib.parse.urlparse(url)
            query_params = urllib.parse.parse_qs(parsed.query)
            
            return {
                'scheme': parsed.scheme,
                'netloc': parsed.netloc,
                'path': parsed.path,
                'params': parsed.params,
                'query': parsed.query,
                'fragment': parsed.fragment,
                'query_params': query_params,
                'port': parsed.port,
                'hostname': parsed.hostname,
                'username': parsed.username,
                'password': parsed.password,
            }
        except Exception:
            return {}
    
    @staticmethod
    def extract_parameters(url: str) -> Dict[str, List[str]]:
        """
        Extract parameters from URL.
        
        Args:
            url: URL string
            
        Returns:
            Dictionary of parameters
        """
        try:
            parsed = urllib.parse.urlparse(url)
            return urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        except Exception:
            return {}
    
    @staticmethod
    def reconstruct_url(components: Dict[str, str]) -> str:
        """
        Reconstruct URL from components.
        
        Args:
            components: URL components dictionary
            
        Returns:
            Reconstructed URL
        """
        return urllib.parse.urlunparse((
            components.get('scheme', ''),
            components.get('netloc', ''),
            components.get('path', ''),
            components.get('params', ''),
            components.get('query', ''),
            components.get('fragment', ''),
        ))
    
    @staticmethod
    def normalize_url(url: str) -> str:
        """
        Normalize URL for consistent processing.
        
        Args:
            url: URL string
            
        Returns:
            Normalized URL
        """
        try:
            # Parse URL
            parsed = urllib.parse.urlparse(url.strip())
            
            # Normalize scheme
            scheme = parsed.scheme.lower() if parsed.scheme else 'http'
            
            # Normalize netloc
            netloc = parsed.netloc.lower()
            
            # Normalize path
            path = urllib.parse.quote(parsed.path) if parsed.path else '/'
            
            # Sort query parameters for consistency
            if parsed.query:
                params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                sorted_params = sorted(params.items())
                query = urllib.parse.urlencode(sorted_params, doseq=True)
            else:
                query = ''
            
            # Reconstruct URL
            normalized = urllib.parse.urlunparse((
                scheme, netloc, path, '', query, ''
            ))
            
            return normalized
            
        except Exception:
            return url
    
    @staticmethod
    def is_suspicious_url(url: str) -> Tuple[bool, List[str]]:
        """
        Check if URL contains suspicious patterns.
        
        Args:
            url: URL string
            
        Returns:
            Tuple of (is_suspicious, list_of_reasons)
        """
        suspicious_patterns = {
            'sql_injection': [r'union\s+select', r'drop\s+table', r"'\s*or\s*'1'\s*=\s*'1"],
            'xss': [r'<script', r'javascript:', r'onerror\s*=', r'alert\s*\('],
            'directory_traversal': [r'\.\./', r'\.\.\\', r'/etc/passwd', r'windows/system32'],
            'command_injection': [r';\s*ls', r';\s*cat', r';\s*whoami', r'\|\s*id'],
        }
        
        reasons = []
        url_lower = url.lower()
        
        for attack_type, patterns in suspicious_patterns.items():
            for pattern in patterns:
                if re.search(pattern, url_lower, re.IGNORECASE):
                    reasons.append(f"{attack_type}: {pattern}")
        
        return bool(reasons), reasons


class IPAnalyzer:
    """
    IP address analysis and geolocation utilities.
    """
    
    @staticmethod
    def is_private_ip(ip: str) -> bool:
        """
        Check if IP address is private.
        
        Args:
            ip: IP address string
            
        Returns:
            True if private IP
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private
        except ValueError:
            return False
    
    @staticmethod
    def is_loopback_ip(ip: str) -> bool:
        """
        Check if IP address is loopback.
        
        Args:
            ip: IP address string
            
        Returns:
            True if loopback IP
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_loopback
        except ValueError:
            return False
    
    @staticmethod
    def get_ip_network(ip: str, prefix_length: int = 24) -> Optional[str]:
        """
        Get network address for IP.
        
        Args:
            ip: IP address string
            prefix_length: Network prefix length
            
        Returns:
            Network address or None
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
            network = ipaddress.ip_network(f"{ip_obj}/{prefix_length}", strict=False)
            return str(network)
        except ValueError:
            return None
    
    @staticmethod
    def resolve_hostname(ip: str) -> Optional[str]:
        """
        Resolve IP address to hostname.
        
        Args:
            ip: IP address string
            
        Returns:
            Hostname or None
        """
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except (socket.herror, socket.gaierror):
            return None
    
    @staticmethod
    def categorize_ip(ip: str) -> str:
        """
        Categorize IP address type.
        
        Args:
            ip: IP address string
            
        Returns:
            IP category string
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
            
            if ip_obj.is_loopback:
                return "loopback"
            elif ip_obj.is_private:
                return "private"
            elif ip_obj.is_multicast:
                return "multicast"
            elif ip_obj.is_reserved:
                return "reserved"
            elif ip_obj.is_link_local:
                return "link_local"
            else:
                return "public"
                
        except ValueError:
            return "invalid"
    
    @staticmethod
    def get_ip_info(ip: str) -> Dict[str, Any]:
        """
        Get comprehensive IP address information.
        
        Args:
            ip: IP address string
            
        Returns:
            Dictionary with IP information
        """
        info = {
            'ip': ip,
            'valid': DataHelpers.validate_ip_address(ip),
            'category': IPAnalyzer.categorize_ip(ip),
            'is_private': IPAnalyzer.is_private_ip(ip),
            'is_loopback': IPAnalyzer.is_loopback_ip(ip),
            'hostname': IPAnalyzer.resolve_hostname(ip),
            'network_24': IPAnalyzer.get_ip_network(ip, 24),
            'network_16': IPAnalyzer.get_ip_network(ip, 16),
        }
        
        return info


def main():
    """
    Main function for testing helper utilities.
    """
    # Test ConfigManager
    print("Testing ConfigManager...")
    config_manager = ConfigManager()
    config_manager.set('detection.confidence_threshold', 0.8)
    config_manager.set('gui.port', 5000)
    print(f"Config value: {config_manager.get('detection.confidence_threshold')}")
    
    # Test URLProcessor
    print("\nTesting URLProcessor...")
    url = "http://example.com/search?q=test&category=all#results"
    parsed = URLProcessor.parse_url(url)
    print(f"Parsed URL: {parsed}")
    
    suspicious_url = "http://example.com/search?q=' OR 1=1--"
    is_suspicious, reasons = URLProcessor.is_suspicious_url(suspicious_url)
    print(f"Suspicious URL: {is_suspicious}, Reasons: {reasons}")
    
    # Test IPAnalyzer
    print("\nTesting IPAnalyzer...")
    test_ips = ["192.168.1.1", "8.8.8.8", "127.0.0.1", "invalid"]
    for ip in test_ips:
        info = IPAnalyzer.get_ip_info(ip)
        print(f"IP {ip}: {info}")


if __name__ == "__main__":
    main()
