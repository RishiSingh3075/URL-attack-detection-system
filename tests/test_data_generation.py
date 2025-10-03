"""
Test suite for data generation modules.

This module contains tests for all data generation functionality including
dataset generators and attack simulators.
"""

import unittest
import sys
import os
import tempfile
import json
from unittest.mock import Mock, patch

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../src'))

from data_generation import (
    DatasetGenerator, GenerationConfig, AttackRecord,
    SQLMapSimulator, BurpSuiteSimulator, CombinedSimulator
)


class TestGenerationConfig(unittest.TestCase):
    """Test GenerationConfig class."""
    
    def test_default_config(self):
        """Test default configuration values."""
        config = GenerationConfig()
        
        self.assertEqual(config.output_directory, "data/simulated")
        self.assertEqual(config.records_per_type, 100)
        self.assertTrue(config.include_successful_attacks)
        self.assertTrue(config.include_failed_attacks)
        self.assertEqual(config.time_range_hours, 24)
        
        # Check default lists
        self.assertIn("csv", config.output_formats)
        self.assertIn("json", config.output_formats)
        self.assertGreater(len(config.target_urls), 0)
        self.assertGreater(len(config.attack_types), 0)
    
    def test_custom_config(self):
        """Test custom configuration values."""
        config = GenerationConfig(
            output_directory="custom/path",
            records_per_type=50,
            output_formats=["xml"],
            attack_types=["sql_injection", "xss"],
            use_threading=False
        )
        
        self.assertEqual(config.output_directory, "custom/path")
        self.assertEqual(config.records_per_type, 50)
        self.assertEqual(config.output_formats, ["xml"])
        self.assertEqual(config.attack_types, ["sql_injection", "xss"])
        self.assertFalse(config.use_threading)


class TestAttackRecord(unittest.TestCase):
    """Test AttackRecord data structure."""
    
    def test_record_creation(self):
        """Test creating an attack record."""
        record = AttackRecord(
            timestamp="2024-10-02T14:30:15",
            attack_id="test_001",
            attack_type="sql_injection",
            source_ip="192.168.1.100",
            target_url="http://example.com/login",
            target_parameter="password",
            payload="' OR 1=1--",
            method="POST",
            success=True,
            confidence=0.95,
            severity="high",
            description="SQL injection attack",
            tool_used="sqlmap"
        )
        
        self.assertEqual(record.attack_type, "sql_injection")
        self.assertEqual(record.source_ip, "192.168.1.100")
        self.assertEqual(record.payload, "' OR 1=1--")
        self.assertTrue(record.success)
        self.assertEqual(record.confidence, 0.95)
        self.assertIsInstance(record.headers, dict)
        self.assertIsInstance(record.metadata, dict)
    
    def test_record_defaults(self):
        """Test default values for attack record."""
        record = AttackRecord(
            timestamp="2024-10-02T14:30:15",
            attack_id="test_001",
            attack_type="xss",
            source_ip="10.0.0.1",
            target_url="http://test.com",
            target_parameter="q",
            payload="<script>alert(1)</script>"
        )
        
        self.assertEqual(record.method, "GET")
        self.assertFalse(record.success)
        self.assertEqual(record.confidence, 0.5)
        self.assertEqual(record.severity, "medium")


class TestSQLMapSimulator(unittest.TestCase):
    """Test SQLMap simulator functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.simulator = SQLMapSimulator()
    
    def test_payload_generation(self):
        """Test SQL injection payload generation."""
        target_urls = ["http://test.com/login?user=admin&pass=123"]
        payloads = self.simulator.generate_payloads(target_urls, count=10)
        
        self.assertEqual(len(payloads), 10)
        
        for payload in payloads:
            self.assertIsNotNone(payload.payload)
            self.assertIsNotNone(payload.attack_type)
            self.assertIsNotNone(payload.target_parameter)
            self.assertIsInstance(payload.success_indicators, list)
            self.assertGreaterEqual(payload.risk_level, 1)
            self.assertLessEqual(payload.risk_level, 5)
    
    def test_attack_types(self):
        """Test different SQL injection attack types."""
        target_urls = ["http://test.com/search?id=1"]
        payloads = self.simulator.generate_payloads(target_urls, count=50)
        
        attack_types = set(payload.attack_type for payload in payloads)
        
        # Should include various attack types
        expected_types = ['union', 'boolean', 'time', 'error', 'stacked']
        for expected_type in expected_types:
            self.assertIn(expected_type, attack_types, 
                         f"Missing attack type: {expected_type}")
    
    def test_sqlmap_commands(self):
        """Test SQLMap command generation."""
        target_urls = ["http://test.com/page?id=1"]
        commands = self.simulator.generate_sqlmap_commands(target_urls)
        
        self.assertGreater(len(commands), 0)
        
        for command in commands[:5]:  # Check first 5
            self.assertIn('command', command)
            self.assertIn('technique', command)
            self.assertIn('description', command)
            self.assertIn('risk', command)
            self.assertIn('level', command)
            self.assertIn('sqlmap', command['command'])
    
    def test_attack_session_simulation(self):
        """Test attack session simulation."""
        session = self.simulator.simulate_attack_session(
            "http://test.com/login?user=admin", 
            duration_minutes=5
        )
        
        self.assertIn('session_id', session)
        self.assertIn('target_url', session)
        self.assertIn('start_time', session)
        self.assertIn('phases', session)
        self.assertIn('success', session)
        
        # Should have multiple phases
        self.assertGreater(len(session['phases']), 0)
        
        for phase in session['phases']:
            self.assertIn('name', phase)
            self.assertIn('success', phase)
            self.assertIn('duration_seconds', phase)


class TestBurpSuiteSimulator(unittest.TestCase):
    """Test Burp Suite simulator functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.simulator = BurpSuiteSimulator()
    
    def test_proxy_session_simulation(self):
        """Test proxy session simulation."""
        target_domains = ["example.com", "test.org"]
        session = self.simulator.simulate_proxy_session(target_domains, duration_minutes=10)
        
        self.assertIn('session_id', session)
        self.assertIn('requests_captured', session)
        self.assertIn('responses_captured', session)
        self.assertIn('requests', session)
        self.assertIn('responses', session)
        self.assertIn('statistics', session)
        
        # Should have captured some requests
        self.assertGreater(session['requests_captured'], 0)
        self.assertEqual(session['requests_captured'], len(session['requests']))
    
    def test_active_scan_simulation(self):
        """Test active scan simulation."""
        target_urls = ["http://test.com/login", "http://test.com/search"]
        scan_results = self.simulator.simulate_active_scan(target_urls)
        
        self.assertIn('scan_id', scan_results)
        self.assertIn('scan_type', scan_results)
        self.assertIn('vulnerabilities_found', scan_results)
        self.assertIn('vulnerabilities', scan_results)
        self.assertIn('scan_details', scan_results)
        
        self.assertEqual(scan_results['scan_type'], 'active')
        
        # Check vulnerability structure
        for vuln in scan_results['vulnerabilities']:
            self.assertIn('name', vuln)
            self.assertIn('severity', vuln)
            self.assertIn('confidence', vuln)
            self.assertIn('url', vuln)
    
    def test_intruder_attack_simulation(self):
        """Test intruder attack simulation."""
        attack_types = ["sniper", "battering_ram", "pitchfork", "cluster_bomb"]
        
        for attack_type in attack_types:
            with self.subTest(attack_type=attack_type):
                results = self.simulator.simulate_intruder_attack(
                    "http://test.com/login", attack_type
                )
                
                self.assertIn('attack_id', results)
                self.assertIn('attack_type', results)
                self.assertIn('total_requests', results)
                self.assertIn('results', results)
                
                self.assertEqual(results['attack_type'], attack_type)
                self.assertGreater(results['total_requests'], 0)
    
    def test_spider_crawl_simulation(self):
        """Test spider crawl simulation."""
        spider_results = self.simulator.simulate_spider_crawl("example.com", max_depth=2)
        
        self.assertIn('crawl_id', spider_results)
        self.assertIn('target_domain', spider_results)
        self.assertIn('discovered_urls', spider_results)
        self.assertIn('crawl_details', spider_results)
        
        self.assertEqual(spider_results['target_domain'], "example.com")
        self.assertGreater(len(spider_results['discovered_urls']), 0)


class TestCombinedSimulator(unittest.TestCase):
    """Test combined XSS and command injection simulator."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.simulator = CombinedSimulator()
    
    def test_combined_dataset_generation(self):
        """Test combined dataset generation."""
        target_urls = ["http://test.com/search", "http://test.com/exec"]
        dataset = self.simulator.generate_combined_dataset(target_urls)
        
        self.assertIn('generation_time', dataset)
        self.assertIn('target_urls', dataset)
        self.assertIn('attack_types', dataset)
        self.assertIn('xss_attacks', dataset)
        self.assertIn('command_injection_attacks', dataset)
        self.assertIn('statistics', dataset)
        
        # Should have both attack types
        self.assertGreater(len(dataset['xss_attacks']), 0)
        self.assertGreater(len(dataset['command_injection_attacks']), 0)
        
        # Check XSS attack structure
        for xss_attack in dataset['xss_attacks'][:3]:  # Check first 3
            self.assertIn('payload', xss_attack)
            self.assertIn('context', xss_attack)
            self.assertIn('success_probability', xss_attack)
        
        # Check command injection attack structure
        for cmd_attack in dataset['command_injection_attacks'][:3]:  # Check first 3
            self.assertIn('payload', cmd_attack)
            self.assertIn('injection_type', cmd_attack)
            self.assertIn('operating_system', cmd_attack)
            self.assertIn('command', cmd_attack)
    
    def test_comprehensive_scan(self):
        """Test comprehensive scan functionality."""
        scan_results = self.simulator.run_comprehensive_scan("http://test.com/page")
        
        self.assertIn('scan_id', scan_results)
        self.assertIn('target_url', scan_results)
        self.assertIn('xss_scan', scan_results)
        self.assertIn('command_injection_scan', scan_results)
        self.assertIn('summary', scan_results)
        
        # Check summary
        summary = scan_results['summary']
        self.assertIn('total_vulnerabilities', summary)
        self.assertIn('xss_vulnerabilities', summary)
        self.assertIn('command_injection_vulnerabilities', summary)


class TestDatasetGenerator(unittest.TestCase):
    """Test main dataset generator functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.config = GenerationConfig(
            output_directory=self.temp_dir,
            records_per_type=10,
            attack_types=["sql_injection", "xss"],
            use_threading=False  # Disable for testing
        )
        self.generator = DatasetGenerator(self.config)
    
    def tearDown(self):
        """Clean up test fixtures."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_sql_injection_dataset_generation(self):
        """Test SQL injection dataset generation."""
        records = self.generator.generate_sql_injection_dataset(count=5)
        
        self.assertEqual(len(records), 5)
        
        for record in records:
            self.assertEqual(record.attack_type, "sql_injection")
            self.assertEqual(record.tool_used, "sqlmap")
            self.assertIsNotNone(record.payload)
            self.assertIsNotNone(record.target_parameter)
    
    def test_xss_dataset_generation(self):
        """Test XSS dataset generation."""
        records = self.generator.generate_xss_dataset(count=5)
        
        self.assertEqual(len(records), 5)
        
        for record in records:
            self.assertEqual(record.attack_type, "xss")
            self.assertEqual(record.tool_used, "xsstrike")
            self.assertIsNotNone(record.payload)
    
    def test_command_injection_dataset_generation(self):
        """Test command injection dataset generation."""
        records = self.generator.generate_command_injection_dataset(count=5)
        
        self.assertEqual(len(records), 5)
        
        for record in records:
            self.assertEqual(record.attack_type, "command_injection")
            self.assertEqual(record.tool_used, "commix")
            self.assertIsNotNone(record.payload)
    
    def test_comprehensive_dataset_generation(self):
        """Test comprehensive dataset generation."""
        results = self.generator.generate_comprehensive_dataset()
        
        self.assertIn('start_time', results)
        self.assertIn('end_time', results)
        self.assertIn('total_records', results)
        self.assertIn('attack_types_generated', results)
        self.assertIn('tools_used', results)
        self.assertIn('output_files', results)
        
        # Should generate records for configured attack types
        self.assertGreater(results['total_records'], 0)
        self.assertIn('sql_injection', results['attack_types_generated'])
        self.assertIn('xss', results['attack_types_generated'])
    
    def test_output_file_generation(self):
        """Test that output files are created."""
        results = self.generator.generate_comprehensive_dataset()
        
        self.assertGreater(len(results['output_files']), 0)
        
        # Check that files exist
        for file_path in results['output_files']:
            self.assertTrue(os.path.exists(file_path), f"Output file not found: {file_path}")
    
    def test_threading_vs_sequential(self):
        """Test threading vs sequential generation."""
        # Test sequential
        config_sequential = GenerationConfig(
            output_directory=self.temp_dir,
            records_per_type=5,
            attack_types=["sql_injection"],
            use_threading=False
        )
        generator_sequential = DatasetGenerator(config_sequential)
        results_sequential = generator_sequential.generate_comprehensive_dataset()
        
        # Test threading (if supported)
        config_threaded = GenerationConfig(
            output_directory=self.temp_dir,
            records_per_type=5,
            attack_types=["sql_injection"],
            use_threading=True,
            max_workers=2
        )
        generator_threaded = DatasetGenerator(config_threaded)
        results_threaded = generator_threaded.generate_comprehensive_dataset()
        
        # Both should produce similar results
        self.assertEqual(results_sequential['total_records'], results_threaded['total_records'])
    
    def test_error_handling(self):
        """Test error handling in dataset generation."""
        # Test with invalid output directory
        config_invalid = GenerationConfig(
            output_directory="/invalid/path/that/does/not/exist",
            records_per_type=1
        )
        
        # Should handle gracefully
        try:
            generator_invalid = DatasetGenerator(config_invalid)
            # Should not raise exception during initialization
        except Exception as e:
            self.fail(f"Generator initialization failed: {e}")


class TestDataGenerationIntegration(unittest.TestCase):
    """Integration tests for data generation."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
    
    def tearDown(self):
        """Clean up test fixtures."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_full_generation_pipeline(self):
        """Test the complete generation pipeline."""
        config = GenerationConfig(
            output_directory=self.temp_dir,
            records_per_type=20,
            output_formats=["csv", "json"],
            attack_types=["sql_injection", "xss", "command_injection"],
            use_threading=False
        )
        
        generator = DatasetGenerator(config)
        results = generator.generate_comprehensive_dataset()
        
        # Verify results
        self.assertGreater(results['total_records'], 0)
        self.assertEqual(len(results['attack_types_generated']), 3)
        self.assertGreater(len(results['output_files']), 0)
        
        # Check output files
        csv_files = [f for f in results['output_files'] if f.endswith('.csv')]
        json_files = [f for f in results['output_files'] if f.endswith('.json')]
        
        self.assertGreater(len(csv_files), 0, "No CSV files generated")
        self.assertGreater(len(json_files), 0, "No JSON files generated")
        
        # Verify file contents
        import pandas as pd
        
        for csv_file in csv_files:
            df = pd.read_csv(csv_file)
            self.assertGreater(len(df), 0, f"Empty CSV file: {csv_file}")
            
            # Check required columns
            required_columns = ['attack_type', 'payload', 'target_url']
            for col in required_columns:
                self.assertIn(col, df.columns, f"Missing column {col} in {csv_file}")
        
        for json_file in json_files:
            with open(json_file, 'r') as f:
                data = json.load(f)
            
            self.assertIn('records', data, f"No records in JSON file: {json_file}")
            self.assertGreater(len(data['records']), 0, f"Empty records in {json_file}")
    
    def test_realistic_dataset_size(self):
        """Test generation of realistically sized dataset."""
        config = GenerationConfig(
            output_directory=self.temp_dir,
            records_per_type=100,
            attack_types=["sql_injection", "xss"],
            use_threading=True
        )
        
        generator = DatasetGenerator(config)
        
        import time
        start_time = time.time()
        results = generator.generate_comprehensive_dataset()
        generation_time = time.time() - start_time
        
        # Should complete in reasonable time
        self.assertLess(generation_time, 60, "Generation took too long")
        
        # Should generate expected number of records
        expected_records = 100 * 2  # 100 per attack type, 2 attack types
        self.assertGreaterEqual(results['total_records'], expected_records * 0.8, 
                               "Generated fewer records than expected")


if __name__ == '__main__':
    # Create test suite
    test_classes = [
        TestGenerationConfig,
        TestAttackRecord,
        TestSQLMapSimulator,
        TestBurpSuiteSimulator,
        TestCombinedSimulator,
        TestDatasetGenerator,
        TestDataGenerationIntegration,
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
