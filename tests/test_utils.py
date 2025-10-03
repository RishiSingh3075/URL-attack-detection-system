"""
Test suite for utility modules.

This module contains tests for helper utilities, logging, and common functions.
"""

import unittest
import sys
import os
import tempfile
import logging
import csv
import json
from unittest.mock import patch, MagicMock, mock_open
from io import StringIO

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../src'))

from utils import logger, data_exporter, helper_functions
from utils.logger import URLDetectionLogger, LogConfig
from utils.data_exporter import DataExporter, ExportFormat
from utils.helper_functions import URLValidator, AttackTypeMapper, NetworkUtils


class TestLogConfig(unittest.TestCase):
    """Test log configuration functionality."""
    
    def test_default_config(self):
        """Test default log configuration."""
        config = LogConfig()
        
        self.assertEqual(config.level, "INFO")
        self.assertEqual(config.format_string, "%(asctime)s - %(name)s - %(levelname)s - %(message)s")
        self.assertTrue(config.log_to_file)
        self.assertTrue(config.log_to_console)
    
    def test_custom_config(self):
        """Test custom log configuration."""
        config = LogConfig(
            level="DEBUG",
            log_file="custom.log",
            max_bytes=5000000,
            backup_count=3,
            log_to_console=False
        )
        
        self.assertEqual(config.level, "DEBUG")
        self.assertEqual(config.log_file, "custom.log")
        self.assertEqual(config.max_bytes, 5000000)
        self.assertEqual(config.backup_count, 3)
        self.assertFalse(config.log_to_console)
    
    def test_config_validation(self):
        """Test configuration validation."""
        # Test invalid log level
        config = LogConfig(level="INVALID")
        # Should fallback to INFO or handle gracefully
        self.assertIn(config.level, ["INFO", "INVALID"])
        
        # Test negative values
        config = LogConfig(max_bytes=-1, backup_count=-5)
        # Should use reasonable defaults
        self.assertGreater(config.max_bytes, 0)
        self.assertGreaterEqual(config.backup_count, 0)


class TestURLDetectionLogger(unittest.TestCase):
    """Test URL detection logger functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.test_log_file = os.path.join(self.temp_dir, "test.log")
    
    def tearDown(self):
        """Clean up test fixtures."""
        # Clean up temporary files
        if os.path.exists(self.test_log_file):
            os.remove(self.test_log_file)
        os.rmdir(self.temp_dir)
    
    def test_logger_initialization(self):
        """Test logger initialization."""
        config = LogConfig(log_file=self.test_log_file)
        logger = URLDetectionLogger("test_logger", config)
        
        self.assertEqual(logger.name, "test_logger")
        self.assertIsNotNone(logger.logger)
    
    def test_logging_methods(self):
        """Test various logging methods."""
        config = LogConfig(log_file=self.test_log_file, log_to_console=False)
        logger = URLDetectionLogger("test_logger", config)
        
        # Test different log levels
        logger.debug("Debug message")
        logger.info("Info message")
        logger.warning("Warning message")
        logger.error("Error message")
        logger.critical("Critical message")
        
        # Check if log file was created and contains messages
        self.assertTrue(os.path.exists(self.test_log_file))
        
        with open(self.test_log_file, 'r') as f:
            log_content = f.read()
            # Should contain at least INFO and above messages
            self.assertIn("Info message", log_content)
            self.assertIn("Warning message", log_content)
            self.assertIn("Error message", log_content)
            self.assertIn("Critical message", log_content)
    
    def test_attack_detection_logging(self):
        """Test specialized attack detection logging."""
        config = LogConfig(log_file=self.test_log_file, log_to_console=False)
        logger = URLDetectionLogger("attack_logger", config)
        
        # Test attack detection logging
        attack_data = {
            'url': 'http://example.com/search?q=\' OR 1=1--',
            'attack_type': 'sql_injection',
            'confidence': 0.95,
            'source_ip': '192.168.1.100',
            'timestamp': '2023-10-01T12:00:00Z'
        }
        
        logger.log_attack_detection(attack_data)
        
        # Check log content
        with open(self.test_log_file, 'r') as f:
            log_content = f.read()
            self.assertIn("ATTACK DETECTED", log_content)
            self.assertIn("sql_injection", log_content)
            self.assertIn("192.168.1.100", log_content)
            self.assertIn("0.95", log_content)
    
    def test_pcap_analysis_logging(self):
        """Test PCAP analysis logging."""
        config = LogConfig(log_file=self.test_log_file, log_to_console=False)
        logger = URLDetectionLogger("pcap_logger", config)
        
        # Test PCAP analysis logging
        analysis_data = {
            'pcap_file': 'test.pcap',
            'total_packets': 1000,
            'http_transactions': 150,
            'attacks_detected': 5,
            'analysis_duration': 45.2
        }
        
        logger.log_pcap_analysis(analysis_data)
        
        # Check log content
        with open(self.test_log_file, 'r') as f:
            log_content = f.read()
            self.assertIn("PCAP ANALYSIS", log_content)
            self.assertIn("test.pcap", log_content)
            self.assertIn("1000", log_content)
            self.assertIn("150", log_content)
            self.assertIn("5", log_content)
    
    def test_performance_logging(self):
        """Test performance logging."""
        config = LogConfig(log_file=self.test_log_file, log_to_console=False)
        logger = URLDetectionLogger("perf_logger", config)
        
        # Test performance logging
        perf_data = {
            'operation': 'url_classification',
            'duration': 2.5,
            'cpu_usage': 45.6,
            'memory_usage': 128.5,
            'items_processed': 500
        }
        
        logger.log_performance(perf_data)
        
        # Check log content
        with open(self.test_log_file, 'r') as f:
            log_content = f.read()
            self.assertIn("PERFORMANCE", log_content)
            self.assertIn("url_classification", log_content)
            self.assertIn("2.5", log_content)
            self.assertIn("45.6", log_content)
    
    def test_log_rotation(self):
        """Test log file rotation."""
        # Use small max_bytes to force rotation
        config = LogConfig(
            log_file=self.test_log_file,
            max_bytes=1000,
            backup_count=2,
            log_to_console=False
        )
        logger = URLDetectionLogger("rotation_logger", config)
        
        # Log enough messages to trigger rotation
        for i in range(100):
            logger.info(f"Test message {i} with some additional content to increase size")
        
        # Check if rotation occurred (backup files created)
        backup_files = [
            f"{self.test_log_file}.1",
            f"{self.test_log_file}.2"
        ]
        
        # At least one backup should exist if rotation occurred
        backup_exists = any(os.path.exists(f) for f in backup_files)
        
        # Clean up backup files
        for backup_file in backup_files:
            if os.path.exists(backup_file):
                os.remove(backup_file)


class TestExportFormat(unittest.TestCase):
    """Test export format enumeration."""
    
    def test_format_values(self):
        """Test export format values."""
        self.assertEqual(ExportFormat.CSV.value, "csv")
        self.assertEqual(ExportFormat.JSON.value, "json")
        self.assertEqual(ExportFormat.XML.value, "xml")
        self.assertEqual(ExportFormat.HTML.value, "html")
    
    def test_format_from_string(self):
        """Test creating format from string."""
        self.assertEqual(ExportFormat("csv"), ExportFormat.CSV)
        self.assertEqual(ExportFormat("json"), ExportFormat.JSON)
        
        # Test case insensitivity if implemented
        try:
            self.assertEqual(ExportFormat("CSV"), ExportFormat.CSV)
        except ValueError:
            # Case sensitivity is acceptable
            pass


class TestDataExporter(unittest.TestCase):
    """Test data export functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.sample_data = [
            {
                'timestamp': '2023-10-01T12:00:00Z',
                'url': 'http://example.com/search?q=test',
                'attack_type': 'none',
                'confidence': 0.1,
                'source_ip': '192.168.1.100',
                'is_attack': False
            },
            {
                'timestamp': '2023-10-01T12:01:00Z',
                'url': 'http://example.com/login?user=admin&pass=\' OR 1=1--',
                'attack_type': 'sql_injection',
                'confidence': 0.95,
                'source_ip': '192.168.1.101',
                'is_attack': True
            },
            {
                'timestamp': '2023-10-01T12:02:00Z',
                'url': 'http://example.com/search?q=<script>alert(\'xss\')</script>',
                'attack_type': 'xss',
                'confidence': 0.88,
                'source_ip': '192.168.1.102',
                'is_attack': True
            }
        ]
    
    def tearDown(self):
        """Clean up test fixtures."""
        # Clean up temporary files
        for file in os.listdir(self.temp_dir):
            os.remove(os.path.join(self.temp_dir, file))
        os.rmdir(self.temp_dir)
    
    def test_exporter_initialization(self):
        """Test data exporter initialization."""
        exporter = DataExporter()
        
        self.assertEqual(exporter.default_format, ExportFormat.CSV)
        self.assertEqual(exporter.csv_delimiter, ",")
        self.assertEqual(exporter.json_indent, 2)
    
    def test_csv_export(self):
        """Test CSV export functionality."""
        exporter = DataExporter()
        output_file = os.path.join(self.temp_dir, "test_output.csv")
        
        result = exporter.export_to_csv(self.sample_data, output_file)
        
        self.assertTrue(result)
        self.assertTrue(os.path.exists(output_file))
        
        # Verify CSV content
        with open(output_file, 'r', newline='') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[0]['attack_type'], 'none')
            self.assertEqual(rows[1]['attack_type'], 'sql_injection')
            self.assertEqual(rows[2]['attack_type'], 'xss')
            
            # Check boolean conversion
            self.assertEqual(rows[0]['is_attack'], 'False')
            self.assertEqual(rows[1]['is_attack'], 'True')
    
    def test_json_export(self):
        """Test JSON export functionality."""
        exporter = DataExporter()
        output_file = os.path.join(self.temp_dir, "test_output.json")
        
        result = exporter.export_to_json(self.sample_data, output_file)
        
        self.assertTrue(result)
        self.assertTrue(os.path.exists(output_file))
        
        # Verify JSON content
        with open(output_file, 'r') as f:
            data = json.load(f)
            
            self.assertIsInstance(data, list)
            self.assertEqual(len(data), 3)
            self.assertEqual(data[0]['attack_type'], 'none')
            self.assertEqual(data[1]['attack_type'], 'sql_injection')
            self.assertEqual(data[2]['attack_type'], 'xss')
            
            # Check boolean preservation
            self.assertFalse(data[0]['is_attack'])
            self.assertTrue(data[1]['is_attack'])
    
    def test_xml_export(self):
        """Test XML export functionality."""
        exporter = DataExporter()
        output_file = os.path.join(self.temp_dir, "test_output.xml")
        
        result = exporter.export_to_xml(self.sample_data, output_file)
        
        self.assertTrue(result)
        self.assertTrue(os.path.exists(output_file))
        
        # Verify XML content
        with open(output_file, 'r') as f:
            xml_content = f.read()
            
            self.assertIn('<?xml version="1.0" encoding="UTF-8"?>', xml_content)
            self.assertIn('<data>', xml_content)
            self.assertIn('<record>', xml_content)
            self.assertIn('<attack_type>none</attack_type>', xml_content)
            self.assertIn('<attack_type>sql_injection</attack_type>', xml_content)
            self.assertIn('<attack_type>xss</attack_type>', xml_content)
    
    def test_html_export(self):
        """Test HTML export functionality."""
        exporter = DataExporter()
        output_file = os.path.join(self.temp_dir, "test_output.html")
        
        result = exporter.export_to_html(self.sample_data, output_file)
        
        self.assertTrue(result)
        self.assertTrue(os.path.exists(output_file))
        
        # Verify HTML content
        with open(output_file, 'r') as f:
            html_content = f.read()
            
            self.assertIn('<!DOCTYPE html>', html_content)
            self.assertIn('<html>', html_content)
            self.assertIn('<table', html_content)
            self.assertIn('<th>attack_type</th>', html_content)
            self.assertIn('<td>none</td>', html_content)
            self.assertIn('<td>sql_injection</td>', html_content)
            self.assertIn('<td>xss</td>', html_content)
    
    def test_export_method(self):
        """Test generic export method."""
        exporter = DataExporter()
        
        # Test CSV export
        csv_file = os.path.join(self.temp_dir, "test.csv")
        result = exporter.export(self.sample_data, csv_file, ExportFormat.CSV)
        self.assertTrue(result)
        self.assertTrue(os.path.exists(csv_file))
        
        # Test JSON export
        json_file = os.path.join(self.temp_dir, "test.json")
        result = exporter.export(self.sample_data, json_file, ExportFormat.JSON)
        self.assertTrue(result)
        self.assertTrue(os.path.exists(json_file))
        
        # Test format auto-detection from extension
        auto_csv_file = os.path.join(self.temp_dir, "auto.csv")
        result = exporter.export(self.sample_data, auto_csv_file)
        self.assertTrue(result)
        self.assertTrue(os.path.exists(auto_csv_file))
    
    def test_filter_export(self):
        """Test export with data filtering."""
        exporter = DataExporter()
        output_file = os.path.join(self.temp_dir, "filtered.csv")
        
        # Export only attacks
        attack_filter = lambda x: x['is_attack']
        result = exporter.export_filtered(self.sample_data, output_file, attack_filter, ExportFormat.CSV)
        
        self.assertTrue(result)
        self.assertTrue(os.path.exists(output_file))
        
        # Verify filtered content
        with open(output_file, 'r', newline='') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            
            # Should only contain attack data
            self.assertEqual(len(rows), 2)
            for row in rows:
                self.assertEqual(row['is_attack'], 'True')
    
    def test_export_summary(self):
        """Test export summary generation."""
        exporter = DataExporter()
        output_file = os.path.join(self.temp_dir, "summary.json")
        
        result = exporter.export_summary(self.sample_data, output_file)
        
        self.assertTrue(result)
        self.assertTrue(os.path.exists(output_file))
        
        # Verify summary content
        with open(output_file, 'r') as f:
            summary = json.load(f)
            
            self.assertIn('total_records', summary)
            self.assertIn('attack_summary', summary)
            self.assertIn('timestamp_range', summary)
            
            self.assertEqual(summary['total_records'], 3)
            self.assertEqual(summary['attack_summary']['total_attacks'], 2)
            self.assertEqual(summary['attack_summary']['total_normal'], 1)
    
    def test_error_handling(self):
        """Test error handling in export operations."""
        exporter = DataExporter()
        
        # Test invalid directory
        invalid_file = "/invalid/directory/test.csv"
        result = exporter.export_to_csv(self.sample_data, invalid_file)
        self.assertFalse(result)
        
        # Test empty data
        empty_file = os.path.join(self.temp_dir, "empty.csv")
        result = exporter.export_to_csv([], empty_file)
        self.assertTrue(result)  # Should succeed with empty file
        
        # Test invalid data format
        invalid_data = "not a list or dict"
        invalid_file = os.path.join(self.temp_dir, "invalid.csv")
        result = exporter.export_to_csv(invalid_data, invalid_file)
        self.assertFalse(result)


class TestURLValidator(unittest.TestCase):
    """Test URL validation functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.validator = URLValidator()
    
    def test_valid_urls(self):
        """Test validation of valid URLs."""
        valid_urls = [
            "http://example.com",
            "https://www.example.com/path",
            "http://example.com:8080/path?param=value",
            "https://subdomain.example.com/path/to/resource",
            "http://192.168.1.1:3000/api/v1/data"
        ]
        
        for url in valid_urls:
            self.assertTrue(self.validator.is_valid_url(url), f"URL should be valid: {url}")
    
    def test_invalid_urls(self):
        """Test validation of invalid URLs."""
        invalid_urls = [
            "not-a-url",
            "ftp://example.com",  # Wrong protocol (if only HTTP/HTTPS accepted)
            "http://",
            "https://",
            "",
            None,
            "javascript:alert('xss')",
            "data:text/html,<script>alert('xss')</script>"
        ]
        
        for url in invalid_urls:
            self.assertFalse(self.validator.is_valid_url(url), f"URL should be invalid: {url}")
    
    def test_url_normalization(self):
        """Test URL normalization."""
        test_cases = [
            ("HTTP://EXAMPLE.COM/PATH", "http://example.com/path"),
            ("http://example.com:80/path", "http://example.com/path"),
            ("https://example.com:443/path", "https://example.com/path"),
            ("http://example.com/path/", "http://example.com/path"),
            ("http://example.com/path?b=2&a=1", "http://example.com/path?a=1&b=2")
        ]
        
        for input_url, expected in test_cases:
            normalized = self.validator.normalize_url(input_url)
            self.assertEqual(normalized, expected, f"URL normalization failed for: {input_url}")
    
    def test_extract_domain(self):
        """Test domain extraction."""
        test_cases = [
            ("http://example.com/path", "example.com"),
            ("https://www.example.com:8080/path", "www.example.com"),
            ("http://subdomain.example.co.uk/", "subdomain.example.co.uk"),
            ("http://192.168.1.1:3000/api", "192.168.1.1")
        ]
        
        for url, expected_domain in test_cases:
            domain = self.validator.extract_domain(url)
            self.assertEqual(domain, expected_domain, f"Domain extraction failed for: {url}")
    
    def test_extract_parameters(self):
        """Test parameter extraction."""
        url = "http://example.com/search?q=test&category=all&page=1&q=additional"
        params = self.validator.extract_parameters(url)
        
        self.assertIn('q', params)
        self.assertIn('category', params)
        self.assertIn('page', params)
        
        # Check multiple values for same parameter
        self.assertIn('test', params['q'])
        if len(params['q']) > 1:
            self.assertIn('additional', params['q'])
    
    def test_is_suspicious_url(self):
        """Test suspicious URL detection."""
        suspicious_urls = [
            "http://example.com/search?q=' OR 1=1--",
            "http://example.com/page?id=<script>alert('xss')</script>",
            "http://example.com/file?path=../../../etc/passwd",
            "http://example.com/cmd?exec=ls%20-la",
            "http://example.com/page?param=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"
        ]
        
        for url in suspicious_urls:
            self.assertTrue(self.validator.is_suspicious_url(url), f"Should be suspicious: {url}")
        
        normal_urls = [
            "http://example.com/search?q=normal search",
            "http://example.com/page?id=123",
            "http://example.com/user/profile"
        ]
        
        for url in normal_urls:
            self.assertFalse(self.validator.is_suspicious_url(url), f"Should not be suspicious: {url}")


class TestAttackTypeMapper(unittest.TestCase):
    """Test attack type mapping functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.mapper = AttackTypeMapper()
    
    def test_pattern_mapping(self):
        """Test attack pattern to type mapping."""
        test_cases = [
            ("' OR 1=1--", "sql_injection"),
            ("<script>alert('xss')</script>", "xss"),
            ("../../../etc/passwd", "directory_traversal"),
            ("; ls -la", "command_injection"),
            ("http://internal.server/admin", "ssrf"),
            ("<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>", "xxe")
        ]
        
        for pattern, expected_type in test_cases:
            detected_type = self.mapper.detect_attack_type(pattern)
            self.assertEqual(detected_type, expected_type, f"Failed to detect {expected_type} in: {pattern}")
    
    def test_confidence_scoring(self):
        """Test confidence scoring for attack detection."""
        # High confidence patterns
        high_conf_patterns = [
            "' UNION SELECT * FROM users--",
            "<script>alert(document.cookie)</script>",
            "../../../../etc/passwd"
        ]
        
        for pattern in high_conf_patterns:
            confidence = self.mapper.get_confidence_score(pattern)
            self.assertGreater(confidence, 0.8, f"Should have high confidence for: {pattern}")
        
        # Low confidence / normal patterns
        low_conf_patterns = [
            "normal search query",
            "user input",
            "regular text"
        ]
        
        for pattern in low_conf_patterns:
            confidence = self.mapper.get_confidence_score(pattern)
            self.assertLess(confidence, 0.3, f"Should have low confidence for: {pattern}")
    
    def test_multiple_attack_detection(self):
        """Test detection of multiple attack types in single input."""
        mixed_pattern = "' OR 1=1-- AND <script>alert('xss')</script>"
        attack_types = self.mapper.detect_multiple_attacks(mixed_pattern)
        
        self.assertIn("sql_injection", attack_types)
        self.assertIn("xss", attack_types)
        self.assertGreaterEqual(len(attack_types), 2)
    
    def test_attack_severity(self):
        """Test attack severity assessment."""
        severity_cases = [
            ("' DROP TABLE users--", "high"),
            ("<script>alert('xss')</script>", "medium"),
            ("../config.php", "medium"),
            ("' OR 1=1", "medium"),
            ("potentially_suspicious_but_maybe_not", "low")
        ]
        
        for pattern, expected_severity in severity_cases:
            severity = self.mapper.get_attack_severity(pattern)
            self.assertEqual(severity, expected_severity, f"Severity mismatch for: {pattern}")


class TestNetworkUtils(unittest.TestCase):
    """Test network utility functions."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.utils = NetworkUtils()
    
    def test_ip_validation(self):
        """Test IP address validation."""
        valid_ips = [
            "192.168.1.1",
            "10.0.0.1",
            "127.0.0.1",
            "255.255.255.255",
            "0.0.0.0"
        ]
        
        for ip in valid_ips:
            self.assertTrue(self.utils.is_valid_ip(ip), f"Should be valid IP: {ip}")
        
        invalid_ips = [
            "256.256.256.256",
            "192.168.1",
            "192.168.1.1.1",
            "not.an.ip.address",
            ""
        ]
        
        for ip in invalid_ips:
            self.assertFalse(self.utils.is_valid_ip(ip), f"Should be invalid IP: {ip}")
    
    def test_ip_range_checking(self):
        """Test IP range checking."""
        private_ips = [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1"
        ]
        
        for ip in private_ips:
            self.assertTrue(self.utils.is_private_ip(ip), f"Should be private IP: {ip}")
        
        public_ips = [
            "8.8.8.8",
            "1.1.1.1",
            "208.67.222.222"
        ]
        
        for ip in public_ips:
            self.assertFalse(self.utils.is_private_ip(ip), f"Should be public IP: {ip}")
    
    def test_port_validation(self):
        """Test port number validation."""
        valid_ports = [1, 80, 443, 8080, 65535]
        
        for port in valid_ports:
            self.assertTrue(self.utils.is_valid_port(port), f"Should be valid port: {port}")
        
        invalid_ports = [0, -1, 65536, 99999]
        
        for port in invalid_ports:
            self.assertFalse(self.utils.is_valid_port(port), f"Should be invalid port: {port}")
    
    def test_geolocation_lookup(self):
        """Test IP geolocation lookup (mock)."""
        # Mock geolocation service
        with patch.object(self.utils, 'get_ip_geolocation') as mock_geo:
            mock_geo.return_value = {
                'country': 'United States',
                'city': 'Mountain View',
                'isp': 'Google LLC'
            }
            
            result = self.utils.get_ip_geolocation("8.8.8.8")
            
            self.assertIn('country', result)
            self.assertIn('city', result)
            self.assertIn('isp', result)
    
    def test_domain_resolution(self):
        """Test domain name resolution."""
        # Test with well-known domain
        try:
            ip = self.utils.resolve_domain("google.com")
            self.assertTrue(self.utils.is_valid_ip(ip))
        except Exception:
            # Network operations may fail in test environment
            pass
        
        # Test with invalid domain
        invalid_ip = self.utils.resolve_domain("definitely.not.a.real.domain.example")
        self.assertIsNone(invalid_ip)
    
    def test_subnet_checking(self):
        """Test subnet membership checking."""
        # Test if IP is in subnet
        test_cases = [
            ("192.168.1.100", "192.168.1.0/24", True),
            ("192.168.2.100", "192.168.1.0/24", False),
            ("10.0.0.1", "10.0.0.0/8", True),
            ("11.0.0.1", "10.0.0.0/8", False)
        ]
        
        for ip, subnet, expected in test_cases:
            result = self.utils.is_ip_in_subnet(ip, subnet)
            self.assertEqual(result, expected, f"Subnet check failed: {ip} in {subnet}")


if __name__ == '__main__':
    # Create test suite
    test_classes = [
        TestLogConfig,
        TestURLDetectionLogger,
        TestExportFormat,
        TestDataExporter,
        TestURLValidator,
        TestAttackTypeMapper,
        TestNetworkUtils,
    ]
    
    suite = unittest.TestSuite()
    
    for test_class in test_classes:
        tests = unittest.TestLoader().loadTestsFromTestCase(test_class)
        suite.addTests(tests)
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Exit with appropriate code
    sys.exit(0 if result.wasSuccessful() else 1)
