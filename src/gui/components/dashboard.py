"""
Dashboard Component

This module provides dashboard functionality for the URL Attack Detection System,
including statistics display, charts, and real-time monitoring.

Classes:
    DashboardManager: Main dashboard management
    StatisticsCalculator: Statistics computation
    ChartGenerator: Chart and visualization generation
"""

import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from collections import defaultdict, Counter


class StatisticsCalculator:
    """Calculate various statistics for the dashboard."""
    
    def __init__(self):
        """Initialize the statistics calculator."""
        self.start_time = datetime.now()
    
    def calculate_attack_stats(self, detection_results: List[Dict]) -> Dict[str, Any]:
        """
        Calculate attack-related statistics.
        
        Args:
            detection_results: List of detection results
            
        Returns:
            Dictionary with attack statistics
        """
        if not detection_results:
            return {
                'total_attacks': 0,
                'successful_attacks': 0,
                'failed_attacks': 0,
                'success_rate': 0.0,
                'attacks_by_type': {},
                'attacks_by_severity': {},
                'attacks_by_hour': {},
                'top_sources': [],
                'top_targets': [],
            }
        
        stats = {
            'total_attacks': len(detection_results),
            'successful_attacks': 0,
            'failed_attacks': 0,
            'attacks_by_type': Counter(),
            'attacks_by_severity': Counter(),
            'attacks_by_hour': defaultdict(int),
            'source_ips': Counter(),
            'target_urls': Counter(),
        }
        
        for result in detection_results:
            # Success/failure count
            if result.get('success', False):
                stats['successful_attacks'] += 1
            else:
                stats['failed_attacks'] += 1
            
            # Attack type distribution
            attack_type = result.get('attack_type', 'unknown')
            stats['attacks_by_type'][attack_type] += 1
            
            # Severity distribution
            severity = result.get('severity', 'unknown')
            stats['attacks_by_severity'][severity] += 1
            
            # Time-based distribution
            if 'timestamp' in result:
                try:
                    timestamp = datetime.fromisoformat(result['timestamp'].replace('Z', '+00:00'))
                    hour = timestamp.hour
                    stats['attacks_by_hour'][hour] += 1
                except (ValueError, AttributeError):
                    pass
            
            # Source IP tracking
            source_ip = result.get('source_ip')
            if source_ip:
                stats['source_ips'][source_ip] += 1
            
            # Target URL tracking
            target_url = result.get('url')
            if target_url:
                stats['target_urls'][target_url] += 1
        
        # Calculate success rate
        stats['success_rate'] = (stats['successful_attacks'] / stats['total_attacks'] * 100) if stats['total_attacks'] > 0 else 0
        
        # Get top sources and targets
        stats['top_sources'] = [
            {'ip': ip, 'count': count} 
            for ip, count in stats['source_ips'].most_common(10)
        ]
        
        stats['top_targets'] = [
            {'url': url, 'count': count} 
            for url, count in stats['target_urls'].most_common(10)
        ]
        
        return stats


class ChartGenerator:
    """Generate chart data for dashboard visualizations."""
    
    @staticmethod
    def generate_attack_type_chart(attack_stats: Dict[str, Any]) -> Dict[str, Any]:
        """Generate attack type distribution chart data."""
        return {
            'type': 'pie',
            'title': 'Attack Types Distribution',
            'data': {
                'labels': list(attack_stats['attacks_by_type'].keys()),
                'values': list(attack_stats['attacks_by_type'].values())
            }
        }
    
    @staticmethod
    def generate_severity_chart(attack_stats: Dict[str, Any]) -> Dict[str, Any]:
        """Generate severity distribution chart data."""
        return {
            'type': 'bar',
            'title': 'Attack Severity Distribution',
            'data': {
                'labels': list(attack_stats['attacks_by_severity'].keys()),
                'values': list(attack_stats['attacks_by_severity'].values())
            }
        }
    
    @staticmethod
    def generate_timeline_chart(attack_stats: Dict[str, Any]) -> Dict[str, Any]:
        """Generate attack timeline chart data."""
        # Create 24-hour timeline
        hours = list(range(24))
        values = [attack_stats['attacks_by_hour'].get(hour, 0) for hour in hours]
        
        return {
            'type': 'line',
            'title': 'Attacks by Hour of Day',
            'data': {
                'labels': [f"{hour:02d}:00" for hour in hours],
                'values': values
            }
        }


class DashboardManager:
    """Main dashboard management class."""
    
    def __init__(self):
        """Initialize the dashboard manager."""
        self.stats_calculator = StatisticsCalculator()
        self.chart_generator = ChartGenerator()
        
        # Store data for dashboard
        self.detection_results = []
        self.system_stats = {}
    
    def update_detection_results(self, new_results: List[Dict]):
        """
        Update detection results for dashboard display.
        
        Args:
            new_results: New detection results to add
        """
        self.detection_results.extend(new_results)
        
        # Keep only recent results (last 24 hours)
        cutoff_time = datetime.now() - timedelta(hours=24)
        self.detection_results = [
            result for result in self.detection_results
            if self._is_recent_result(result, cutoff_time)
        ]
    
    def get_dashboard_data(self) -> Dict[str, Any]:
        """
        Get comprehensive dashboard data.
        
        Returns:
            Dictionary with all dashboard data
        """
        # Calculate attack statistics
        attack_stats = self.stats_calculator.calculate_attack_stats(self.detection_results)
        
        # Generate chart data
        charts = {
            'attack_types': self.chart_generator.generate_attack_type_chart(attack_stats),
            'severity': self.chart_generator.generate_severity_chart(attack_stats),
            'timeline': self.chart_generator.generate_timeline_chart(attack_stats),
        }
        
        # Recent alerts (last 10)
        recent_alerts = self._get_recent_alerts(10)
        
        # System health metrics
        system_health = self._get_system_health()
        
        return {
            'timestamp': datetime.now().isoformat(),
            'attack_stats': attack_stats,
            'charts': charts,
            'recent_alerts': recent_alerts,
            'system_health': system_health,
            'summary': {
                'total_attacks_24h': attack_stats['total_attacks'],
                'active_threats': len([r for r in self.detection_results if r.get('success', False)]),
                'detection_rate': attack_stats['success_rate'],
                'most_common_attack': max(attack_stats['attacks_by_type'], key=attack_stats['attacks_by_type'].get) if attack_stats['attacks_by_type'] else 'None',
            }
        }
    
    def _is_recent_result(self, result: Dict, cutoff_time: datetime) -> bool:
        """Check if result is recent enough for dashboard."""
        try:
            if 'timestamp' in result:
                result_time = datetime.fromisoformat(result['timestamp'].replace('Z', '+00:00'))
                return result_time >= cutoff_time
        except (ValueError, AttributeError):
            pass
        
        # If no valid timestamp, keep for now
        return True
    
    def _get_recent_alerts(self, limit: int = 10) -> List[Dict]:
        """Get recent high-priority alerts."""
        high_priority_results = [
            result for result in self.detection_results
            if result.get('severity') in ['high', 'critical'] and result.get('success', False)
        ]
        
        # Sort by timestamp (most recent first)
        high_priority_results.sort(
            key=lambda x: x.get('timestamp', ''), 
            reverse=True
        )
        
        return high_priority_results[:limit]
    
    def _get_system_health(self) -> Dict[str, Any]:
        """Get system health metrics."""
        # This would integrate with actual system monitoring
        return {
            'status': 'healthy',
            'cpu_usage': 45.2,
            'memory_usage': 67.8,
            'disk_usage': 23.1,
            'uptime_hours': 72.5,
            'detection_engine_status': 'active',
            'database_status': 'connected',
            'export_service_status': 'active',
        }
    
    def export_dashboard_data(self, format_type: str = 'json') -> str:
        """
        Export dashboard data for external use.
        
        Args:
            format_type: Export format (json, csv)
            
        Returns:
            Serialized dashboard data
        """
        data = self.get_dashboard_data()
        
        if format_type.lower() == 'json':
            return json.dumps(data, indent=2, default=str)
        elif format_type.lower() == 'csv':
            # Convert to CSV format (simplified)
            import csv
            import io
            
            output = io.StringIO()
            writer = csv.writer(output)
            
            # Write attack statistics
            writer.writerow(['Metric', 'Value'])
            writer.writerow(['Total Attacks', data['attack_stats']['total_attacks']])
            writer.writerow(['Successful Attacks', data['attack_stats']['successful_attacks']])
            writer.writerow(['Success Rate', f"{data['attack_stats']['success_rate']:.2f}%"])
            
            return output.getvalue()
        else:
            raise ValueError(f"Unsupported export format: {format_type}")


def main():
    """Test the dashboard functionality."""
    # Sample detection results
    sample_results = [
        {
            'attack_type': 'sql_injection',
            'severity': 'high',
            'success': True,
            'timestamp': '2024-10-02T14:30:15',
            'source_ip': '192.168.1.100',
            'url': 'http://example.com/login'
        },
        {
            'attack_type': 'xss',
            'severity': 'medium', 
            'success': False,
            'timestamp': '2024-10-02T14:35:22',
            'source_ip': '10.0.0.50',
            'url': 'http://example.com/search'
        }
    ]
    
    # Test dashboard
    dashboard = DashboardManager()
    dashboard.update_detection_results(sample_results)
    
    data = dashboard.get_dashboard_data()
    print("Dashboard Data:")
    print(json.dumps(data, indent=2, default=str))


if __name__ == "__main__":
    main()
