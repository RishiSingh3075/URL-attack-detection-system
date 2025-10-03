"""
PCAP Ingestion Module

This module provides functionality for parsing and analyzing PCAP files
to extract HTTP traffic and detect URL-based attacks.

Main Components:
- PcapParser: Core PCAP file parsing functionality
- PcapAttackDetector: Attack detection in PCAP traffic
- HTTPExtractor: HTTP request/response extraction
- TrafficAnalyzer: Traffic pattern analysis

Classes:
    PcapAnalyzer: Main interface for PCAP analysis
    HTTPTransaction: HTTP request/response pair
    NetworkPacket: Network packet representation
"""

from .pcap_parser import PcapParser, NetworkPacket, HTTPTransaction
from .pcap_attack_detector import PcapAttackDetector

__all__ = [
    "PcapParser",
    "PcapAttackDetector", 
    "NetworkPacket",
    "HTTPTransaction",
    "PcapAnalyzer"
]

# Main analyzer class combining parser and detector
class PcapAnalyzer:
    """
    Main PCAP analysis interface that combines parsing and attack detection.
    """
    
    def __init__(self, config=None):
        """Initialize the PCAP analyzer."""
        self.parser = PcapParser(config)
        self.detector = PcapAttackDetector(config)
    
    def analyze_file(self, pcap_file):
        """Analyze a PCAP file for attacks."""
        # Parse PCAP to extract HTTP transactions
        transactions = self.parser.parse_file(pcap_file)
        
        # Detect attacks in transactions
        results = self.detector.detect_attacks(transactions)
        
        return results
    
    def process_file(self, pcap_file):
        """Process a PCAP file and return analysis results."""
        return self.analyze_file(pcap_file)
