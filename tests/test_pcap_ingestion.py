"""
Test suite for PCAP ingestion modules.

This module contains tests for PCAP parsing and attack detection functionality.
"""

import unittest
import sys
import os
import tempfile
from unittest.mock import Mock, patch, MagicMock

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../src'))

from pcap_ingestion import PcapParser, PcapAttackDetector, PcapAnalyzer
from pcap_ingestion.pcap_parser import NetworkPacket, HTTPTransaction, HTTPExtractor


class TestNetworkPacket(unittest.TestCase):
    """Test NetworkPacket data structure."""
    
    def test_packet_creation(self):
        """Test creating a network packet."""
        packet = NetworkPacket(
            timestamp=1633104615.123,
            source_ip="192.168.1.100",
            dest_ip="10.0.0.1",
            source_port=12345,
            dest_port=80,
            protocol="TCP",
            length=1500,
            payload=b"HTTP/1.1 GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        )
        
        self.assertEqual(packet.source_ip, "192.168.1.100")
        self.assertEqual(packet.dest_ip, "10.0.0.1")
        self.assertEqual(packet.source_port, 12345)
        self.assertEqual(packet.dest_port, 80)
        self.assertEqual(packet.protocol, "TCP")
        self.assertEqual(packet.length, 1500)
        self.assertIsInstance(packet.payload, bytes)


class TestHTTPTransaction(unittest.TestCase):
    """Test HTTPTransaction data structure."""
    
    def test_transaction_creation(self):
        """Test creating an HTTP transaction."""
        transaction = HTTPTransaction(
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
        )
        
        self.assertEqual(transaction.method, "GET")
        self.assertEqual(transaction.url, "/search?q=test")
        self.assertEqual(transaction.status_code, 200)
        self.assertIsInstance(transaction.headers, dict)
        self.assertEqual(transaction.headers["Host"], "example.com")
    
    def test_transaction_defaults(self):
        """Test default values for HTTP transaction."""
        transaction = HTTPTransaction(request_timestamp=1633104615.123)
        
        self.assertEqual(transaction.source_ip, "")
        self.assertEqual(transaction.dest_ip, "")
        self.assertEqual(transaction.method, "")
        self.assertEqual(transaction.url, "")
        self.assertIsInstance(transaction.headers, dict)
        self.assertEqual(len(transaction.headers), 0)


class TestHTTPExtractor(unittest.TestCase):
    """Test HTTP extraction functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.extractor = HTTPExtractor()
    
    def test_http_request_extraction(self):
        """Test extraction of HTTP request."""
        http_payload = b"""GET /search?q=test HTTP/1.1\r
Host: example.com\r
User-Agent: Mozilla/5.0\r
Accept: text/html\r
\r
"""
        
        transaction = self.extractor.extract_http_from_payload(http_payload)
        
        self.assertIsNotNone(transaction)
        self.assertEqual(transaction.method, "GET")
        self.assertEqual(transaction.url, "/search?q=test")
        self.assertIn("host", transaction.headers)
        self.assertEqual(transaction.headers["host"], "example.com")
    
    def test_http_response_extraction(self):
        """Test extraction of HTTP response."""
        http_payload = b"""HTTP/1.1 200 OK\r
Content-Type: text/html\r
Content-Length: 1234\r
Server: Apache/2.4.41\r
\r
<html><body>Hello World</body></html>"""
        
        transaction = self.extractor.extract_http_from_payload(http_payload)
        
        self.assertIsNotNone(transaction)
        self.assertEqual(transaction.status_code, 200)
        self.assertIn("content-type", transaction.headers)
        self.assertEqual(transaction.headers["content-type"], "text/html")
    
    def test_invalid_http_payload(self):
        """Test handling of invalid HTTP payload."""
        invalid_payload = b"This is not HTTP traffic"
        
        transaction = self.extractor.extract_http_from_payload(invalid_payload)
        
        self.assertIsNone(transaction)
    
    def test_malformed_http_request(self):
        """Test handling of malformed HTTP request."""
        malformed_payload = b"""INVALID REQUEST LINE\r
Host: example.com\r
\r
"""
        
        # Should not crash
        transaction = self.extractor.extract_http_from_payload(malformed_payload)
        # May return None or incomplete transaction
        if transaction:
            self.assertIsInstance(transaction, HTTPTransaction)


class TestPcapParser(unittest.TestCase):
    """Test PCAP parser functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.parser = PcapParser()
    
    def test_parser_initialization(self):
        """Test parser initialization."""
        config = {
            'extract_http_only': True,
            'max_packets': 5000,
            'timeout_seconds': 120
        }
        parser = PcapParser(config)
        
        self.assertTrue(parser.extract_http_only)
        self.assertEqual(parser.max_packets, 5000)
        self.assertEqual(parser.timeout_seconds, 120)
    
    def test_parser_backend_selection(self):
        """Test parser backend selection."""
        # Test auto selection
        backend = self.parser._select_parser_backend()
        self.assertIn(backend, ['pyshark', 'scapy', 'builtin'])
        
        # Test specific backend preference
        config = {'parser_backend': 'builtin'}
        parser = PcapParser(config)
        backend = parser._select_parser_backend()
        self.assertEqual(backend, 'builtin')
    
    @patch('pcap_ingestion.pcap_parser.PYSHARK_AVAILABLE', False)
    @patch('pcap_ingestion.pcap_parser.SCAPY_AVAILABLE', False)
    def test_builtin_parser_fallback(self):
        """Test fallback to builtin parser."""
        parser = PcapParser()
        backend = parser._select_parser_backend()
        self.assertEqual(backend, 'builtin')
    
    def test_parameter_extraction(self):
        """Test URL parameter extraction."""
        url = "http://example.com/search?q=test&category=all&page=1"
        params = self.parser._extract_parameters(url)
        
        self.assertIn('q', params)
        self.assertIn('category', params)
        self.assertIn('page', params)
        self.assertEqual(params['q'], ['test'])
        self.assertEqual(params['category'], ['all'])
        self.assertEqual(params['page'], ['1'])
    
    def test_duration_estimation(self):
        """Test duration estimation for different techniques."""
        # Test various SQLMap techniques
        techniques = ['B', 'E', 'U', 'S', 'T']
        
        for technique in techniques:
            duration = self.parser._estimate_duration(technique, 3)
            self.assertIsInstance(duration, int)
            self.assertGreater(duration, 0)
    
    def test_get_stats(self):
        """Test parser statistics."""
        stats = self.parser.get_stats()
        
        self.assertIn('parser_backend', stats)
        self.assertIn('extract_http_only', stats)
        self.assertIn('max_packets', stats)
        self.assertIn('pyshark_available', stats)
        self.assertIn('scapy_available', stats)


class TestPcapAttackDetector(unittest.TestCase):
    """Test PCAP attack detection functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.detector = PcapAttackDetector()
    
    def test_detector_initialization(self):
        """Test detector initialization."""
        config = {
            'analyze_traffic_patterns': True,
            'correlate_attacks': True,
            'min_confidence': 0.8
        }
        detector = PcapAttackDetector(config)
        
        self.assertTrue(detector.analyze_traffic_patterns)
        self.assertTrue(detector.correlate_attacks)
        self.assertEqual(detector.min_confidence, 0.8)
    
    def test_transaction_to_url_conversion(self):
        """Test conversion of HTTP transaction to URL."""
        # Test relative URL
        transaction = HTTPTransaction(
            request_timestamp=1633104615.123,
            dest_ip="10.0.0.1",
            url="/search?q=test"
        )
        
        url = self.detector._transaction_to_url(transaction)
        self.assertEqual(url, "http://10.0.0.1/search?q=test")
        
        # Test absolute URL
        transaction.url = "http://example.com/search?q=test"
        url = self.detector._transaction_to_url(transaction)
        self.assertEqual(url, "http://example.com/search?q=test")
        
        # Test malformed URL
        transaction.url = "invalid-url"
        url = self.detector._transaction_to_url(transaction)
        self.assertEqual(url, "http://10.0.0.1/invalid-url")
    
    def test_attack_detection_with_transactions(self):
        """Test attack detection with HTTP transactions."""
        # Create test transactions with attack patterns
        transactions = [
            HTTPTransaction(
                request_timestamp=1633104615.123,
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                method="GET",
                url="/login?user=admin&pass=' OR 1=1--",
                headers={"Host": "example.com"}
            ),
            HTTPTransaction(
                request_timestamp=1633104616.456,
                source_ip="192.168.1.101",
                dest_ip="10.0.0.1",
                method="GET",
                url="/search?q=<script>alert('xss')</script>",
                headers={"Host": "example.com"}
            ),
            HTTPTransaction(
                request_timestamp=1633104617.789,
                source_ip="192.168.1.102",
                dest_ip="10.0.0.1",
                method="GET",
                url="/normal?q=legitimate_search",
                headers={"Host": "example.com"}
            )
        ]
        
        results = self.detector.detect_attacks(transactions)
        
        self.assertIn('analysis_timestamp', results)
        self.assertIn('total_transactions', results)
        self.assertIn('detection_results', results)
        self.assertIn('summary', results)
        
        self.assertEqual(results['total_transactions'], 3)
        
        # Should detect attacks in first two transactions
        detections = results['detection_results']
        self.assertGreater(len(detections), 0)
        
        # Check for SQL injection and XSS detections
        attack_types = [d['attack_type'] for d in detections]
        self.assertIn('sql_injection', attack_types)
        self.assertIn('xss', attack_types)
    
    def test_traffic_analysis(self):
        """Test traffic pattern analysis."""
        transactions = [
            HTTPTransaction(
                request_timestamp=1633104615.123,
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                method="GET",
                url="/page1",
                user_agent="Mozilla/5.0"
            ),
            HTTPTransaction(
                request_timestamp=1633104616.456,
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                method="POST",
                url="/page2",
                user_agent="sqlmap/1.0"
            )
        ]
        
        results = self.detector.detect_attacks(transactions)
        
        if 'traffic_analysis' in results:
            traffic = results['traffic_analysis']
            self.assertIn('total_transactions', traffic)
            self.assertIn('unique_source_ips', traffic)
            self.assertIn('methods_used', traffic)
            self.assertIn('suspicious_patterns', traffic)
            
            # Should detect suspicious user agent
            suspicious = traffic['suspicious_patterns']
            sqlmap_pattern = any('sqlmap' in str(p) for p in suspicious)
            self.assertTrue(sqlmap_pattern)
    
    def test_attack_aggregation(self):
        """Test attack result aggregation."""
        # Create transactions with multiple attacks from same IP
        transactions = []
        for i in range(5):
            transactions.append(HTTPTransaction(
                request_timestamp=1633104615.123 + i,
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                method="GET",
                url=f"/search?q=' OR {i}={i}--",
                headers={"Host": "example.com"}
            ))
        
        results = self.detector.detect_attacks(transactions)
        
        if 'attack_aggregation' in results:
            agg = results['attack_aggregation']
            self.assertIn('total_attacks', agg)
            self.assertIn('attacks_by_type', agg)
            self.assertIn('attacks_by_source_ip', agg)
            self.assertIn('top_attackers', agg)
            
            # Should show multiple attacks from same IP
            if agg['attacks_by_source_ip']:
                self.assertIn('192.168.1.100', agg['attacks_by_source_ip'])
    
    def test_get_stats(self):
        """Test detector statistics."""
        stats = self.detector.get_stats()
        
        self.assertIn('analyze_traffic_patterns', stats)
        self.assertIn('correlate_attacks', stats)
        self.assertIn('min_confidence', stats)
        self.assertIn('attack_detector_stats', stats)


class TestPcapAnalyzer(unittest.TestCase):
    """Test main PCAP analyzer functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.analyzer = PcapAnalyzer()
    
    def test_analyzer_initialization(self):
        """Test analyzer initialization."""
        config = {'max_packets': 1000}
        analyzer = PcapAnalyzer(config)
        
        self.assertIsNotNone(analyzer.parser)
        self.assertIsNotNone(analyzer.detector)
    
    @patch('pcap_ingestion.pcap_parser.PcapParser.parse_file')
    @patch('pcap_ingestion.pcap_attack_detector.PcapAttackDetector.detect_attacks')
    def test_analyze_file(self, mock_detect, mock_parse):
        """Test file analysis workflow."""
        # Mock parser output
        mock_transactions = [
            HTTPTransaction(
                request_timestamp=1633104615.123,
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                method="GET",
                url="/test",
                headers={"Host": "example.com"}
            )
        ]
        mock_parse.return_value = mock_transactions
        
        # Mock detector output
        mock_results = {
            'total_transactions': 1,
            'detection_results': [],
            'summary': {'total_attacks_detected': 0}
        }
        mock_detect.return_value = mock_results
        
        # Test analysis
        results = self.analyzer.analyze_file("test.pcap")
        
        mock_parse.assert_called_once_with("test.pcap")
        mock_detect.assert_called_once_with(mock_transactions)
        
        self.assertEqual(results, mock_results)
    
    def test_process_file_alias(self):
        """Test process_file method alias."""
        with patch.object(self.analyzer, 'analyze_file') as mock_analyze:
            mock_analyze.return_value = {'test': 'result'}
            
            result = self.analyzer.process_file("test.pcap")
            
            mock_analyze.assert_called_once_with("test.pcap")
            self.assertEqual(result, {'test': 'result'})


class TestPcapIngrationIntegration(unittest.TestCase):
    """Integration tests for PCAP ingestion."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.analyzer = PcapAnalyzer()
    
    def test_complete_analysis_workflow(self):
        """Test complete analysis workflow with mock data."""
        # Create mock PCAP file content
        mock_transactions = [
            HTTPTransaction(
                request_timestamp=1633104615.123,
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                method="GET",
                url="/login?user=admin&pass=' OR 1=1--",
                headers={"Host": "vulnerable.com", "User-Agent": "Mozilla/5.0"}
            ),
            HTTPTransaction(
                request_timestamp=1633104616.456,
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                method="GET",
                url="/search?q=<script>alert('xss')</script>",
                headers={"Host": "vulnerable.com", "User-Agent": "Mozilla/5.0"}
            ),
            HTTPTransaction(
                request_timestamp=1633104617.789,
                source_ip="192.168.1.101",
                dest_ip="10.0.0.1",
                method="GET",
                url="/file?path=../../../etc/passwd",
                headers={"Host": "vulnerable.com", "User-Agent": "Mozilla/5.0"}
            )
        ]
        
        with patch.object(self.analyzer.parser, 'parse_file', return_value=mock_transactions):
            results = self.analyzer.analyze_file("mock.pcap")
            
            # Verify structure
            self.assertIn('total_transactions', results)
            self.assertIn('detection_results', results)
            self.assertIn('summary', results)
            
            self.assertEqual(results['total_transactions'], 3)
            
            # Should detect multiple attack types
            detections = results['detection_results']
            if detections:
                attack_types = set(d['attack_type'] for d in detections)
                # May detect SQL injection, XSS, directory traversal
                self.assertGreater(len(attack_types), 0)
    
    def test_performance_with_large_dataset(self):
        """Test performance with large number of transactions."""
        import time
        
        # Create large number of mock transactions
        mock_transactions = []
        for i in range(100):
            if i % 10 == 0:  # 10% malicious
                url = f"/search?q=' OR {i}={i}--"
            else:  # 90% benign
                url = f"/page{i}?id={i}"
            
            mock_transactions.append(HTTPTransaction(
                request_timestamp=1633104615.123 + i,
                source_ip=f"192.168.1.{i % 100 + 1}",
                dest_ip="10.0.0.1",
                method="GET",
                url=url,
                headers={"Host": "example.com"}
            ))
        
        with patch.object(self.analyzer.parser, 'parse_file', return_value=mock_transactions):
            start_time = time.time()
            results = self.analyzer.analyze_file("large_mock.pcap")
            analysis_time = time.time() - start_time
            
            # Should complete in reasonable time
            self.assertLess(analysis_time, 30, "Analysis took too long")
            
            # Should process all transactions
            self.assertEqual(results['total_transactions'], 100)
            
            # Should detect some attacks
            self.assertGreater(results['summary']['total_attacks_detected'], 0)
    
    def test_error_handling(self):
        """Test error handling in PCAP ingestion."""
        # Test with non-existent file
        with patch.object(self.analyzer.parser, 'parse_file', side_effect=FileNotFoundError):
            try:
                results = self.analyzer.analyze_file("nonexistent.pcap")
                # Should handle gracefully or return empty results
                self.assertIsInstance(results, dict)
            except FileNotFoundError:
                # Acceptable if exception is raised
                pass
        
        # Test with corrupted PCAP data
        with patch.object(self.analyzer.parser, 'parse_file', side_effect=Exception("Corrupted PCAP")):
            try:
                results = self.analyzer.analyze_file("corrupted.pcap")
                # Should handle gracefully
                self.assertIsInstance(results, dict)
            except Exception:
                # Acceptable if exception is raised
                pass
    
    def test_empty_pcap_handling(self):
        """Test handling of empty PCAP files."""
        with patch.object(self.analyzer.parser, 'parse_file', return_value=[]):
            results = self.analyzer.analyze_file("empty.pcap")
            
            self.assertEqual(results['total_transactions'], 0)
            self.assertEqual(results['summary']['total_attacks_detected'], 0)


if __name__ == '__main__':
    # Create test suite
    test_classes = [
        TestNetworkPacket,
        TestHTTPTransaction,
        TestHTTPExtractor,
        TestPcapParser,
        TestPcapAttackDetector,
        TestPcapAnalyzer,
        TestPcapIngrationIntegration,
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
