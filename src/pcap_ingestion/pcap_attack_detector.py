"""
PCAP Attack Detection Module

This module analyzes HTTP transactions extracted from PCAP files
to detect various types of URL-based attacks.

Classes:
    PcapAttackDetector: Main attack detection engine for PCAP data
    TrafficAnalyzer: Traffic pattern analysis
    AttackAggregator: Attack result aggregation and correlation
"""

import logging
from datetime import datetime
from typing import List, Dict, Optional, Any
from collections import defaultdict, Counter

from .pcap_parser import HTTPTransaction
from ..attack_detection import AttackDetector, DetectionResult, AttackType, SeverityLevel


class TrafficAnalyzer:
    """
    Analyzes traffic patterns in HTTP transactions.
    """
    
    def __init__(self):
        """Initialize the traffic analyzer."""
        self.logger = logging.getLogger(__name__)
    
    def analyze_traffic_patterns(self, transactions: List[HTTPTransaction]) -> Dict[str, Any]:
        """
        Analyze traffic patterns in HTTP transactions.
        
        Args:
            transactions: List of HTTP transactions
            
        Returns:
            Dictionary containing traffic analysis results
        """
        analysis = {
            'total_transactions': len(transactions),
            'unique_source_ips': set(),
            'unique_dest_ips': set(),
            'methods_used': Counter(),
            'status_codes': Counter(),
            'user_agents': Counter(),
            'content_types': Counter(),
            'traffic_by_hour': defaultdict(int),
            'suspicious_patterns': [],
        }
        
        for transaction in transactions:
            # Basic statistics
            if transaction.source_ip:
                analysis['unique_source_ips'].add(transaction.source_ip)
            if transaction.dest_ip:
                analysis['unique_dest_ips'].add(transaction.dest_ip)
            
            if transaction.method:
                analysis['methods_used'][transaction.method] += 1
            if transaction.status_code:
                analysis['status_codes'][transaction.status_code] += 1
            if transaction.user_agent:
                analysis['user_agents'][transaction.user_agent] += 1
            if transaction.content_type:
                analysis['content_types'][transaction.content_type] += 1
            
            # Time-based analysis
            if transaction.request_timestamp:
                hour = datetime.fromtimestamp(transaction.request_timestamp).hour
                analysis['traffic_by_hour'][hour] += 1
            
            # Look for suspicious patterns
            suspicious = self._identify_suspicious_patterns(transaction)
            if suspicious:
                analysis['suspicious_patterns'].extend(suspicious)
        
        # Convert sets to counts for JSON serialization
        analysis['unique_source_ips'] = len(analysis['unique_source_ips'])
        analysis['unique_dest_ips'] = len(analysis['unique_dest_ips'])
        
        return analysis
    
    def _identify_suspicious_patterns(self, transaction: HTTPTransaction) -> List[Dict[str, Any]]:
        """Identify suspicious patterns in a transaction."""
        suspicious = []
        
        # Check for suspicious user agents
        if transaction.user_agent:
            suspicious_ua_patterns = [
                'sqlmap', 'nikto', 'nmap', 'masscan', 'dirbuster',
                'gobuster', 'wfuzz', 'burp', 'zaproxy'
            ]
            
            for pattern in suspicious_ua_patterns:
                if pattern.lower() in transaction.user_agent.lower():
                    suspicious.append({
                        'type': 'suspicious_user_agent',
                        'pattern': pattern,
                        'value': transaction.user_agent,
                        'source_ip': transaction.source_ip
                    })
        
        # Check for suspicious URLs
        if transaction.url:
            suspicious_url_patterns = [
                '../', '..\\', '/etc/passwd', 'cmd.exe', 'powershell',
                '<script>', 'javascript:', 'union select', 'drop table'
            ]
            
            for pattern in suspicious_url_patterns:
                if pattern.lower() in transaction.url.lower():
                    suspicious.append({
                        'type': 'suspicious_url_pattern',
                        'pattern': pattern,
                        'url': transaction.url,
                        'source_ip': transaction.source_ip
                    })
        
        # Check for high frequency from single IP
        # This would require maintaining state across calls
        
        return suspicious


class AttackAggregator:
    """
    Aggregates and correlates attack detection results.
    """
    
    def __init__(self):
        """Initialize the attack aggregator."""
        self.logger = logging.getLogger(__name__)
    
    def aggregate_results(self, results: List[DetectionResult]) -> Dict[str, Any]:
        """
        Aggregate attack detection results.
        
        Args:
            results: List of detection results
            
        Returns:
            Dictionary containing aggregated results
        """
        aggregation = {
            'total_attacks': len(results),
            'attacks_by_type': Counter(),
            'attacks_by_severity': Counter(),
            'attacks_by_source_ip': Counter(),
            'attacks_by_parameter': Counter(),
            'successful_attacks': 0,
            'failed_attacks': 0,
            'high_confidence_attacks': 0,
            'attack_timeline': [],
            'top_attackers': [],
            'attack_summary': {},
        }
        
        for result in results:
            # Basic counts
            aggregation['attacks_by_type'][result.attack_type.value] += 1
            aggregation['attacks_by_severity'][result.severity.value] += 1
            
            if result.source_ip:
                aggregation['attacks_by_source_ip'][result.source_ip] += 1
            
            if result.parameter:
                aggregation['attacks_by_parameter'][result.parameter] += 1
            
            # Success/failure tracking
            if result.success:
                aggregation['successful_attacks'] += 1
            else:
                aggregation['failed_attacks'] += 1
            
            # High confidence attacks
            if result.confidence >= 0.8:
                aggregation['high_confidence_attacks'] += 1
            
            # Timeline data
            if result.timestamp:
                aggregation['attack_timeline'].append({
                    'timestamp': result.timestamp,
                    'attack_type': result.attack_type.value,
                    'severity': result.severity.value,
                    'source_ip': result.source_ip,
                    'confidence': result.confidence
                })
        
        # Generate top attackers list
        aggregation['top_attackers'] = [
            {'ip': ip, 'attack_count': count}
            for ip, count in aggregation['attacks_by_source_ip'].most_common(10)
        ]
        
        # Generate attack summary
        aggregation['attack_summary'] = self._generate_attack_summary(results)
        
        return aggregation
    
    def _generate_attack_summary(self, results: List[DetectionResult]) -> Dict[str, Any]:
        """Generate a summary of attacks."""
        summary = {
            'most_common_attack': None,
            'highest_severity_attack': None,
            'most_confident_attack': None,
            'attack_success_rate': 0.0,
            'average_confidence': 0.0,
        }
        
        if not results:
            return summary
        
        # Most common attack type
        attack_counts = Counter(result.attack_type.value for result in results)
        if attack_counts:
            summary['most_common_attack'] = attack_counts.most_common(1)[0][0]
        
        # Highest severity attack
        severity_order = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
        highest_severity_result = max(
            results, 
            key=lambda r: severity_order.get(r.severity.value, 0)
        )
        summary['highest_severity_attack'] = highest_severity_result.attack_type.value
        
        # Most confident attack
        most_confident_result = max(results, key=lambda r: r.confidence)
        summary['most_confident_attack'] = {
            'attack_type': most_confident_result.attack_type.value,
            'confidence': most_confident_result.confidence
        }
        
        # Success rate
        successful = sum(1 for result in results if result.success)
        summary['attack_success_rate'] = successful / len(results) if results else 0.0
        
        # Average confidence
        total_confidence = sum(result.confidence for result in results)
        summary['average_confidence'] = total_confidence / len(results) if results else 0.0
        
        return summary


class PcapAttackDetector:
    """
    Main attack detection engine for PCAP data.
    
    This class analyzes HTTP transactions extracted from PCAP files
    to detect various types of URL-based attacks.
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the PCAP attack detector.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Initialize components
        self.attack_detector = AttackDetector(self.config.get('attack_detection', {}))
        self.traffic_analyzer = TrafficAnalyzer()
        self.attack_aggregator = AttackAggregator()
        
        # Detection settings
        self.analyze_traffic_patterns = self.config.get('analyze_traffic_patterns', True)
        self.correlate_attacks = self.config.get('correlate_attacks', True)
        self.min_confidence = self.config.get('min_confidence', 0.5)
    
    def detect_attacks(self, transactions: List[HTTPTransaction]) -> Dict[str, Any]:
        """
        Detect attacks in HTTP transactions.
        
        Args:
            transactions: List of HTTP transactions from PCAP
            
        Returns:
            Dictionary containing detection results and analysis
        """
        self.logger.info(f"Analyzing {len(transactions)} HTTP transactions for attacks")
        
        detection_results = {
            'analysis_timestamp': datetime.now().isoformat(),
            'total_transactions': len(transactions),
            'detection_results': [],
            'traffic_analysis': {},
            'attack_aggregation': {},
            'summary': {},
        }
        
        # Detect attacks in each transaction
        all_detections = []
        
        for i, transaction in enumerate(transactions):
            try:
                # Convert transaction to URL format for analysis
                url = self._transaction_to_url(transaction)
                
                if url:
                    # Detect attacks using the main attack detector
                    detections = self.attack_detector.analyze_url(
                        url,
                        method=transaction.method,
                        headers=transaction.headers,
                        body=transaction.body,
                        source_ip=transaction.source_ip
                    )
                    
                    # Filter by confidence threshold
                    filtered_detections = [
                        d for d in detections 
                        if d.confidence >= self.min_confidence
                    ]
                    
                    # Update detection metadata with transaction info
                    for detection in filtered_detections:
                        detection.source_ip = transaction.source_ip
                        detection.timestamp = datetime.fromtimestamp(
                            transaction.request_timestamp
                        ).isoformat() if transaction.request_timestamp else None
                        
                        # Add transaction metadata
                        detection.metadata.update({
                            'transaction_index': i,
                            'dest_ip': transaction.dest_ip,
                            'user_agent': transaction.user_agent,
                            'referer': transaction.referer,
                            'status_code': transaction.status_code,
                        })
                    
                    all_detections.extend(filtered_detections)
                
            except Exception as e:
                self.logger.error(f"Error analyzing transaction {i}: {e}")
                continue
        
        detection_results['detection_results'] = [
            {
                'attack_type': d.attack_type.value,
                'severity': d.severity.value,
                'confidence': d.confidence,
                'url': d.url,
                'parameter': d.parameter,
                'payload': d.payload,
                'description': d.description,
                'evidence': d.evidence,
                'timestamp': d.timestamp,
                'source_ip': d.source_ip,
                'success': d.success,
                'metadata': d.metadata,
            }
            for d in all_detections
        ]
        
        # Analyze traffic patterns
        if self.analyze_traffic_patterns:
            try:
                detection_results['traffic_analysis'] = self.traffic_analyzer.analyze_traffic_patterns(transactions)
            except Exception as e:
                self.logger.error(f"Error in traffic analysis: {e}")
                detection_results['traffic_analysis'] = {}
        
        # Aggregate attack results
        if self.correlate_attacks and all_detections:
            try:
                detection_results['attack_aggregation'] = self.attack_aggregator.aggregate_results(all_detections)
            except Exception as e:
                self.logger.error(f"Error in attack aggregation: {e}")
                detection_results['attack_aggregation'] = {}
        
        # Generate summary
        detection_results['summary'] = {
            'total_attacks_detected': len(all_detections),
            'unique_attack_types': len(set(d.attack_type.value for d in all_detections)),
            'attacks_per_transaction_ratio': len(all_detections) / len(transactions) if transactions else 0,
            'high_severity_attacks': len([d for d in all_detections if d.severity in [SeverityLevel.HIGH, SeverityLevel.CRITICAL]]),
            'successful_attacks': len([d for d in all_detections if d.success]),
        }
        
        self.logger.info(f"Detection complete: {len(all_detections)} attacks found in {len(transactions)} transactions")
        
        return detection_results
    
    def _transaction_to_url(self, transaction: HTTPTransaction) -> Optional[str]:
        """
        Convert HTTP transaction to URL format for analysis.
        
        Args:
            transaction: HTTP transaction object
            
        Returns:
            URL string or None if conversion fails
        """
        try:
            if not transaction.url:
                return None
            
            # Handle relative URLs
            if transaction.url.startswith('/'):
                # Use destination IP as host if available
                host = transaction.dest_ip or 'unknown-host'
                return f"http://{host}{transaction.url}"
            
            # Handle absolute URLs
            elif transaction.url.startswith(('http://', 'https://')):
                return transaction.url
            
            # Handle other cases
            else:
                host = transaction.dest_ip or 'unknown-host'
                return f"http://{host}/{transaction.url}"
            
        except Exception as e:
            self.logger.debug(f"Error converting transaction to URL: {e}")
            return None
    
    def get_stats(self) -> Dict[str, Any]:
        """Get detector statistics."""
        return {
            'analyze_traffic_patterns': self.analyze_traffic_patterns,
            'correlate_attacks': self.correlate_attacks,
            'min_confidence': self.min_confidence,
            'attack_detector_stats': self.attack_detector.get_detector_stats(),
        }


def main():
    """
    Main function for running PCAP attack detector as a standalone script.
    """
    import sys
    from .pcap_parser import PcapParser
    
    if len(sys.argv) != 2:
        print("Usage: python pcap_attack_detector.py <pcap_file>")
        sys.exit(1)
    
    pcap_file = sys.argv[1]
    
    # Parse PCAP file
    parser = PcapParser()
    transactions = parser.parse_file(pcap_file)
    
    # Detect attacks
    detector = PcapAttackDetector()
    results = detector.detect_attacks(transactions)
    
    # Print summary
    print(f"\nPCAP Attack Detection Results for: {pcap_file}")
    print(f"=" * 60)
    print(f"Total transactions analyzed: {results['total_transactions']}")
    print(f"Total attacks detected: {results['summary']['total_attacks_detected']}")
    print(f"Unique attack types: {results['summary']['unique_attack_types']}")
    print(f"High severity attacks: {results['summary']['high_severity_attacks']}")
    print(f"Successful attacks: {results['summary']['successful_attacks']}")
    
    # Show top attack types
    if results.get('attack_aggregation', {}).get('attacks_by_type'):
        print(f"\nTop Attack Types:")
        for attack_type, count in results['attack_aggregation']['attacks_by_type'].most_common(5):
            print(f"  {attack_type}: {count}")


if __name__ == "__main__":
    main()
