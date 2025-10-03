"""
Pytest configuration and shared fixtures for URL Attack Detection System tests.

This module provides common test fixtures, configurations, and utilities
that can be used across all test modules.
"""

import pytest
import os
import tempfile
import shutil
import sys
from datetime import datetime
from unittest.mock import MagicMock, patch

# Add src to path for all tests
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../src'))


@pytest.fixture(scope="session")
def test_data_dir():
    """Create a temporary directory for test data that persists for the session."""
    temp_dir = tempfile.mkdtemp(prefix="url_attack_test_")
    yield temp_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.fixture(scope="function")
def temp_dir():
    """Create a temporary directory for individual test functions."""
    temp_dir = tempfile.mkdtemp(prefix="url_attack_func_test_")
    yield temp_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.fixture
def sample_attack_data():
    """Provide sample attack detection data for testing."""
    return [
        {
            'timestamp': '2023-10-01T12:00:00Z',
            'url': 'http://example.com/search?q=test',
            'attack_type': 'none',
            'confidence': 0.1,
            'source_ip': '192.168.1.100',
            'dest_ip': '10.0.0.1',
            'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'method': 'GET',
            'status_code': 200,
            'is_attack': False,
            'successful_attack': False,
            'description': 'Normal web request'
        },
        {
            'timestamp': '2023-10-01T12:01:00Z',
            'url': 'http://example.com/login?user=admin&pass=\' OR 1=1--',
            'attack_type': 'sql_injection',
            'confidence': 0.95,
            'source_ip': '192.168.1.101',
            'dest_ip': '10.0.0.1',
            'user_agent': 'sqlmap/1.0 (http://sqlmap.org)',
            'method': 'POST',
            'status_code': 200,
            'is_attack': True,
            'successful_attack': True,
            'description': 'SQL injection attack detected in password parameter'
        },
        {
            'timestamp': '2023-10-01T12:02:00Z',
            'url': 'http://example.com/search?q=<script>alert(\'xss\')</script>',
            'attack_type': 'xss',
            'confidence': 0.88,
            'source_ip': '192.168.1.102',
            'dest_ip': '10.0.0.1',
            'user_agent': 'Mozilla/5.0 (compatible; XSStrike/1.0)',
            'method': 'GET',
            'status_code': 200,
            'is_attack': True,
            'successful_attack': False,
            'description': 'Cross-site scripting attempt in search parameter'
        },
        {
            'timestamp': '2023-10-01T12:03:00Z',
            'url': 'http://example.com/file?path=../../../etc/passwd',
            'attack_type': 'directory_traversal',
            'confidence': 0.92,
            'source_ip': '192.168.1.103',
            'dest_ip': '10.0.0.1',
            'user_agent': 'curl/7.68.0',
            'method': 'GET',
            'status_code': 403,
            'is_attack': True,
            'successful_attack': False,
            'description': 'Directory traversal attack attempt'
        },
        {
            'timestamp': '2023-10-01T12:04:00Z',
            'url': 'http://example.com/cmd?exec=ls%20-la',
            'attack_type': 'command_injection',
            'confidence': 0.85,
            'source_ip': '192.168.1.104',
            'dest_ip': '10.0.0.1',
            'user_agent': 'Mozilla/5.0 (X11; Linux x86_64)',
            'method': 'POST',
            'status_code': 500,
            'is_attack': True,
            'successful_attack': True,
            'description': 'Command injection attack successful'
        }
    ]


@pytest.fixture
def sample_http_transactions():
    """Provide sample HTTP transaction data for PCAP testing."""
    from pcap_ingestion.pcap_parser import HTTPTransaction
    
    return [
        HTTPTransaction(
            request_timestamp=1633104615.123,
            response_timestamp=1633104615.456,
            source_ip="192.168.1.100",
            dest_ip="10.0.0.1",
            method="GET",
            url="/search?q=test",
            headers={"Host": "example.com", "User-Agent": "Mozilla/5.0"},
            body="",
            status_code=200,
            user_agent="Mozilla/5.0",
            content_type="text/html"
        ),
        HTTPTransaction(
            request_timestamp=1633104616.789,
            response_timestamp=1633104617.012,
            source_ip="192.168.1.101",
            dest_ip="10.0.0.1",
            method="POST",
            url="/login",
            headers={"Host": "example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body="user=admin&pass=' OR 1=1--",
            status_code=200,
            user_agent="sqlmap/1.0",
            content_type="text/html"
        ),
        HTTPTransaction(
            request_timestamp=1633104618.345,
            response_timestamp=1633104618.567,
            source_ip="192.168.1.102",
            dest_ip="10.0.0.1",
            method="GET",
            url="/search?q=<script>alert('xss')</script>",
            headers={"Host": "example.com", "User-Agent": "Mozilla/5.0"},
            body="",
            status_code=200,
            user_agent="Mozilla/5.0",
            content_type="text/html"
        )
    ]


@pytest.fixture
def sample_network_packets():
    """Provide sample network packet data for testing."""
    from pcap_ingestion.pcap_parser import NetworkPacket
    
    return [
        NetworkPacket(
            timestamp=1633104615.123,
            source_ip="192.168.1.100",
            dest_ip="10.0.0.1",
            source_port=12345,
            dest_port=80,
            protocol="TCP",
            length=1500,
            payload=b"GET /search?q=test HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ),
        NetworkPacket(
            timestamp=1633104616.789,
            source_ip="192.168.1.101",
            dest_ip="10.0.0.1",
            source_port=54321,
            dest_port=80,
            protocol="TCP",
            length=2048,
            payload=b"POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=' OR 1=1--"
        )
    ]


@pytest.fixture
def mock_config():
    """Provide a mock configuration object for testing."""
    return {
        'system': {
            'name': 'URL-Attack-Detection-System',
            'version': '0.1.0',
            'environment': 'testing'
        },
        'logging': {
            'level': 'DEBUG',
            'log_file': 'logs/test.log',
            'max_bytes': 10485760,
            'backup_count': 5
        },
        'data_paths': {
            'base_dir': 'data/',
            'raw': 'data/raw/',
            'processed': 'data/processed/',
            'simulated': 'data/simulated/',
            'models': 'models/',
            'reports': 'reports/'
        },
        'detection_thresholds': {
            'typosquatting': 0.8,
            'sql_injection': 0.75,
            'xss': 0.7,
            'directory_traversal': 0.8,
            'command_injection': 0.8
        },
        'gui': {
            'host': '127.0.0.1',
            'port': 5000,
            'debug_mode': False
        },
        'simulators': {
            'sqlmap': {
                'path': '/usr/bin/sqlmap',
                'default_options': '--batch --random-agent'
            },
            'xsstrike': {
                'path': '/usr/bin/xsstrike.py',
                'default_options': '--skip-dom --skip-html'
            },
            'commix': {
                'path': '/usr/bin/commix.py',
                'default_options': '--batch'
            }
        },
        'pcap_ingestion': {
            'buffer_size': 65535,
            'max_packets_to_process': 10000,
            'output_dir': 'data/processed/pcap_analysis/'
        },
        'exporter': {
            'default_format': 'csv',
            'csv_delimiter': ',',
            'json_indent': 2
        }
    }


@pytest.fixture
def mock_attack_detector():
    """Provide a mock attack detector for testing."""
    mock_detector = MagicMock()
    
    # Mock detection results
    mock_detector.detect_url_attacks.return_value = [
        {
            'url': 'http://example.com/login?user=admin&pass=\' OR 1=1--',
            'attack_type': 'sql_injection',
            'confidence': 0.95,
            'is_attack': True,
            'description': 'SQL injection detected in password parameter'
        }
    ]
    
    mock_detector.classify_url.return_value = {
        'attack_type': 'sql_injection',
        'confidence': 0.95,
        'is_attack': True
    }
    
    return mock_detector


@pytest.fixture
def mock_pcap_parser():
    """Provide a mock PCAP parser for testing."""
    mock_parser = MagicMock()
    
    # Mock parsing results
    mock_parser.parse_file.return_value = [
        # Sample HTTP transactions would be returned here
    ]
    
    mock_parser.get_stats.return_value = {
        'total_packets': 1000,
        'http_packets': 150,
        'parsing_time': 2.5
    }
    
    return mock_parser


@pytest.fixture
def mock_data_exporter():
    """Provide a mock data exporter for testing."""
    mock_exporter = MagicMock()
    
    # Mock export operations
    mock_exporter.export_to_csv.return_value = True
    mock_exporter.export_to_json.return_value = True
    mock_exporter.export_to_xml.return_value = True
    mock_exporter.export_to_html.return_value = True
    
    return mock_exporter


@pytest.fixture
def mock_logger():
    """Provide a mock logger for testing."""
    mock_logger = MagicMock()
    
    # Ensure all logging methods are available
    mock_logger.debug = MagicMock()
    mock_logger.info = MagicMock()
    mock_logger.warning = MagicMock()
    mock_logger.error = MagicMock()
    mock_logger.critical = MagicMock()
    mock_logger.log_attack_detection = MagicMock()
    mock_logger.log_pcap_analysis = MagicMock()
    mock_logger.log_performance = MagicMock()
    
    return mock_logger


@pytest.fixture
def test_urls():
    """Provide test URLs for various attack types."""
    return {
        'normal': [
            'http://example.com/index.html',
            'http://example.com/products?category=electronics',
            'http://example.com/user/profile/view',
            'http://example.com/blog/post?id=123&title=hello-world'
        ],
        'sql_injection': [
            'http://example.com/login?user=admin&pass=\' OR 1=1--',
            'http://example.com/search?id=1\' UNION SELECT * FROM users--',
            'http://example.com/page?id=1; DROP TABLE users;--',
            'http://example.com/search?q=\' OR \'x\'=\'x'
        ],
        'xss': [
            'http://example.com/search?q=<script>alert(\'xss\')</script>',
            'http://example.com/page?name=<img src=x onerror=alert(1)>',
            'http://example.com/comment?text=<svg onload=alert(1)>',
            'http://example.com/input?data=javascript:alert(document.cookie)'
        ],
        'directory_traversal': [
            'http://example.com/file?path=../../../etc/passwd',
            'http://example.com/download?file=..\\..\\..\\windows\\system32\\config\\sam',
            'http://example.com/include?page=../../../../etc/shadow',
            'http://example.com/view?file=..%2F..%2F..%2Fetc%2Fpasswd'
        ],
        'command_injection': [
            'http://example.com/ping?host=8.8.8.8; ls -la',
            'http://example.com/cmd?exec=cat /etc/passwd',
            'http://example.com/system?command=id && whoami',
            'http://example.com/run?cmd=`cat /etc/passwd`'
        ]
    }


@pytest.fixture
def test_pcap_files(test_data_dir):
    """Create test PCAP files for testing."""
    pcap_dir = os.path.join(test_data_dir, 'pcap_files')
    os.makedirs(pcap_dir, exist_ok=True)
    
    # Create dummy PCAP files (would contain actual PCAP data in real tests)
    test_files = {
        'normal_traffic.pcap': os.path.join(pcap_dir, 'normal_traffic.pcap'),
        'attack_traffic.pcap': os.path.join(pcap_dir, 'attack_traffic.pcap'),
        'empty.pcap': os.path.join(pcap_dir, 'empty.pcap'),
        'corrupted.pcap': os.path.join(pcap_dir, 'corrupted.pcap')
    }
    
    # Create the files (with minimal content for testing)
    for filename, filepath in test_files.items():
        with open(filepath, 'wb') as f:
            if 'empty' not in filename:
                f.write(b'\x00' * 100)  # Dummy data
    
    return test_files


@pytest.fixture
def performance_test_data():
    """Provide performance test data with varying sizes."""
    def generate_data(size):
        """Generate test data of specified size."""
        data = []
        for i in range(size):
            data.append({
                'timestamp': f'2023-10-01T12:{i:02d}:{i%60:02d}Z',
                'url': f'http://example.com/page{i}?param={i}',
                'attack_type': 'none' if i % 10 != 0 else 'sql_injection',
                'confidence': 0.1 if i % 10 != 0 else 0.9,
                'source_ip': f'192.168.1.{i % 255}',
                'is_attack': i % 10 == 0
            })
        return data
    
    return {
        'small': generate_data(100),
        'medium': generate_data(1000),
        'large': generate_data(10000)
    }


@pytest.fixture(scope="session")
def database_setup():
    """Set up test database (if needed)."""
    # This would set up a test database for integration tests
    # For now, we'll just return a mock database connection
    mock_db = MagicMock()
    mock_db.execute = MagicMock()
    mock_db.fetchall = MagicMock(return_value=[])
    mock_db.fetchone = MagicMock(return_value=None)
    mock_db.commit = MagicMock()
    mock_db.close = MagicMock()
    
    yield mock_db
    
    # Cleanup would happen here
    mock_db.close()


# Pytest configuration
def pytest_configure(config):
    """Configure pytest with custom markers."""
    config.addinivalue_line(
        "markers", "slow: marks tests as slow (deselect with '-m \"not slow\"')"
    )
    config.addinivalue_line(
        "markers", "integration: marks tests as integration tests"
    )
    config.addinivalue_line(
        "markers", "unit: marks tests as unit tests"
    )
    config.addinivalue_line(
        "markers", "performance: marks tests as performance tests"
    )


def pytest_collection_modifyitems(config, items):
    """Modify test collection to add markers automatically."""
    for item in items:
        # Add 'slow' marker to tests that might be slow
        if 'performance' in item.nodeid or 'large' in item.nodeid:
            item.add_marker(pytest.mark.slow)
        
        # Add 'integration' marker to integration tests
        if 'integration' in item.nodeid or 'test_complete' in item.nodeid:
            item.add_marker(pytest.mark.integration)
        
        # Add 'unit' marker to unit tests (default)
        if not any(marker.name in ['integration', 'performance'] for marker in item.iter_markers()):
            item.add_marker(pytest.mark.unit)


# Helper functions for tests
def create_test_file(filepath, content="test content"):
    """Create a test file with specified content."""
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, 'w') as f:
        f.write(content)
    return filepath


def assert_file_exists(filepath):
    """Assert that a file exists."""
    assert os.path.exists(filepath), f"File does not exist: {filepath}"


def assert_file_contains(filepath, content):
    """Assert that a file contains specific content."""
    assert_file_exists(filepath)
    with open(filepath, 'r') as f:
        file_content = f.read()
        assert content in file_content, f"Content '{content}' not found in file: {filepath}"


def mock_external_service(service_name, return_value=None):
    """Create a context manager for mocking external services."""
    return patch(f'external_services.{service_name}', return_value=return_value)


# Export helper functions so they can be imported
__all__ = [
    'create_test_file',
    'assert_file_exists', 
    'assert_file_contains',
    'mock_external_service'
]
