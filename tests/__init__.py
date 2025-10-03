"""
Test package for URL Attack Detection System.

This package contains all unit tests, integration tests, and test utilities
for the URL Attack Detection System.

Test Structure:
- test_attack_detection/: Tests for attack detection modules
- test_data_generation/: Tests for data generation modules  
- test_pcap_ingestion/: Tests for PCAP ingestion modules
- test_gui/: Tests for GUI components
- test_utils/: Tests for utility modules
- conftest.py: Shared fixtures and test configuration
"""

import os
import sys

# Ensure the src directory is in the Python path for all tests
test_dir = os.path.dirname(__file__)
src_dir = os.path.join(os.path.dirname(test_dir), 'src')
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)

__version__ = '0.1.0'
__author__ = 'URL Attack Detection System Team'
