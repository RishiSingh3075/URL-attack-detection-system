"""
Test runner script for URL Attack Detection System.

This script provides a convenient way to run tests with different configurations
and generate test reports.
"""

import sys
import os
import unittest
import pytest
import argparse
from pathlib import Path

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../src'))


def run_unittest_suite():
    """Run all tests using unittest framework."""
    # Discover and run all tests
    loader = unittest.TestLoader()
    start_dir = os.path.dirname(__file__)
    suite = loader.discover(start_dir, pattern='test_*.py')
    
    # Create test runner with verbose output
    runner = unittest.TextTestRunner(verbosity=2, buffer=True)
    result = runner.run(suite)
    
    # Print summary
    print(f"\n{'='*60}")
    print(f"Tests run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print(f"Skipped: {len(result.skipped) if hasattr(result, 'skipped') else 0}")
    print(f"Success rate: {((result.testsRun - len(result.failures) - len(result.errors)) / result.testsRun * 100):.1f}%")
    print(f"{'='*60}")
    
    return result.wasSuccessful()


def run_pytest_suite(args=None):
    """Run all tests using pytest framework."""
    if args is None:
        args = []
    
    # Default pytest arguments
    pytest_args = [
        '--verbose',
        '--tb=short',
        '--strict-markers',
        '--disable-warnings'
    ] + args
    
    # Run pytest
    exit_code = pytest.main(pytest_args)
    return exit_code == 0


def run_specific_test_module(module_name, framework='pytest'):
    """Run tests for a specific module."""
    test_file = f"test_{module_name}.py"
    test_path = os.path.join(os.path.dirname(__file__), test_file)
    
    if not os.path.exists(test_path):
        print(f"Test file not found: {test_file}")
        return False
    
    if framework == 'pytest':
        return run_pytest_suite([test_path])
    else:
        # Run with unittest
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromName(f'test_{module_name}')
        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
        return result.wasSuccessful()


def run_coverage_analysis():
    """Run tests with coverage analysis."""
    try:
        import coverage
        
        # Create coverage object
        cov = coverage.Coverage(source=['../src'])
        cov.start()
        
        # Run tests
        success = run_pytest_suite(['--quiet'])
        
        # Stop coverage and save
        cov.stop()
        cov.save()
        
        # Generate coverage report
        print("\n" + "="*60)
        print("COVERAGE REPORT")
        print("="*60)
        cov.report()
        
        # Generate HTML coverage report
        html_dir = os.path.join(os.path.dirname(__file__), 'coverage_html')
        cov.html_report(directory=html_dir)
        print(f"\nHTML coverage report generated in: {html_dir}")
        
        return success
        
    except ImportError:
        print("Coverage.py not installed. Install with: pip install coverage")
        return False


def run_performance_tests():
    """Run performance-specific tests."""
    return run_pytest_suite(['-m', 'performance'])


def run_integration_tests():
    """Run integration tests."""
    return run_pytest_suite(['-m', 'integration'])


def run_unit_tests():
    """Run unit tests only."""
    return run_pytest_suite(['-m', 'unit'])


def generate_test_report():
    """Generate comprehensive test report."""
    report_dir = os.path.join(os.path.dirname(__file__), 'test_reports')
    os.makedirs(report_dir, exist_ok=True)
    
    # Generate JUnit XML report
    junit_file = os.path.join(report_dir, 'junit_report.xml')
    
    # Generate HTML report
    html_file = os.path.join(report_dir, 'test_report.html')
    
    pytest_args = [
        '--verbose',
        '--tb=short',
        f'--junit-xml={junit_file}',
        f'--html={html_file}',
        '--self-contained-html'
    ]
    
    success = run_pytest_suite(pytest_args)
    
    if success:
        print(f"\nTest reports generated:")
        print(f"  JUnit XML: {junit_file}")
        print(f"  HTML: {html_file}")
    
    return success


def main():
    """Main test runner function."""
    parser = argparse.ArgumentParser(description='URL Attack Detection System Test Runner')
    parser.add_argument('--framework', choices=['pytest', 'unittest'], default='pytest',
                        help='Test framework to use (default: pytest)')
    parser.add_argument('--module', type=str,
                        help='Run tests for specific module (e.g., attack_detection)')
    parser.add_argument('--coverage', action='store_true',
                        help='Run tests with coverage analysis')
    parser.add_argument('--performance', action='store_true',
                        help='Run performance tests only')
    parser.add_argument('--integration', action='store_true',
                        help='Run integration tests only')
    parser.add_argument('--unit', action='store_true',
                        help='Run unit tests only')
    parser.add_argument('--report', action='store_true',
                        help='Generate comprehensive test report')
    parser.add_argument('--fast', action='store_true',
                        help='Skip slow tests (exclude performance tests)')
    parser.add_argument('--verbose', '-v', action='store_true',
                        help='Verbose output')
    parser.add_argument('--quiet', '-q', action='store_true',
                        help='Quiet output')
    
    args = parser.parse_args()
    
    # Print banner
    print("="*60)
    print("URL ATTACK DETECTION SYSTEM - TEST RUNNER")
    print("="*60)
    
    success = True
    
    try:
        if args.coverage:
            print("Running tests with coverage analysis...")
            success = run_coverage_analysis()
        elif args.module:
            print(f"Running tests for module: {args.module}")
            success = run_specific_test_module(args.module, args.framework)
        elif args.performance:
            print("Running performance tests...")
            success = run_performance_tests()
        elif args.integration:
            print("Running integration tests...")
            success = run_integration_tests()
        elif args.unit:
            print("Running unit tests...")
            success = run_unit_tests()
        elif args.report:
            print("Generating comprehensive test report...")
            success = generate_test_report()
        else:
            # Run all tests
            print("Running all tests...")
            
            pytest_args = []
            if args.verbose:
                pytest_args.append('--verbose')
            if args.quiet:
                pytest_args.extend(['--quiet', '--tb=line'])
            if args.fast:
                pytest_args.extend(['-m', 'not slow'])
            
            if args.framework == 'pytest':
                success = run_pytest_suite(pytest_args)
            else:
                success = run_unittest_suite()
    
    except KeyboardInterrupt:
        print("\nTest run interrupted by user")
        success = False
    except Exception as e:
        print(f"\nError running tests: {e}")
        success = False
    
    # Print final result
    print("\n" + "="*60)
    if success:
        print("ALL TESTS PASSED ✓")
        exit_code = 0
    else:
        print("SOME TESTS FAILED ✗")
        exit_code = 1
    print("="*60)
    
    sys.exit(exit_code)


if __name__ == '__main__':
    main()
