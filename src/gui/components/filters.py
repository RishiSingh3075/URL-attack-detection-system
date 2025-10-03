"""
Filters Component

This module provides filtering functionality for the URL Attack Detection System,
allowing users to filter results by various criteria.
"""

from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta


class FilterManager:
    """Manage filtering options and operations."""
    
    def __init__(self):
        """Initialize the filter manager."""
        self.available_filters = {
            'attack_type': {
                'type': 'select',
                'label': 'Attack Type',
                'options': [
                    'sql_injection', 'xss', 'directory_traversal', 'command_injection',
                    'ssrf', 'lfi_rfi', 'brute_force', 'http_parameter_pollution',
                    'xml_external_entity', 'web_shell_upload', 'typosquatting'
                ]
            },
            'severity': {
                'type': 'select',
                'label': 'Severity',
                'options': ['low', 'medium', 'high', 'critical']
            },
            'success': {
                'type': 'boolean',
                'label': 'Attack Success',
                'options': [True, False]
            },
            'confidence': {
                'type': 'range',
                'label': 'Confidence Level',
                'min': 0.0,
                'max': 1.0,
                'step': 0.1
            },
            'date_range': {
                'type': 'date_range',
                'label': 'Date Range',
                'presets': ['last_hour', 'last_24h', 'last_week', 'last_month']
            },
            'source_ip': {
                'type': 'text',
                'label': 'Source IP',
                'placeholder': 'Enter IP address or CIDR'
            },
            'target_url': {
                'type': 'text',
                'label': 'Target URL',
                'placeholder': 'Enter URL or domain'
            }
        }
        
        self.active_filters = {}
    
    def get_filter_html(self) -> str:
        """Generate HTML for filter interface."""
        html = ['<div class="filter-panel">']
        html.append('<h5><i class="fas fa-filter"></i> Filters</h5>')
        html.append('<form id="filterForm">')
        
        # Attack Type filter
        html.append('<div class="mb-3">')
        html.append('<label class="form-label">Attack Type</label>')
        html.append('<select class="form-select" name="attack_type" id="attack_type">')
        html.append('<option value="">All Attack Types</option>')
        for option in self.available_filters['attack_type']['options']:
            html.append(f'<option value="{option}">{option.replace("_", " ").title()}</option>')
        html.append('</select>')
        html.append('</div>')
        
        # Severity filter
        html.append('<div class="mb-3">')
        html.append('<label class="form-label">Severity</label>')
        html.append('<select class="form-select" name="severity" id="severity">')
        html.append('<option value="">All Severities</option>')
        for option in self.available_filters['severity']['options']:
            html.append(f'<option value="{option}">{option.title()}</option>')
        html.append('</select>')
        html.append('</div>')
        
        # Success filter
        html.append('<div class="mb-3">')
        html.append('<label class="form-label">Attack Success</label>')
        html.append('<select class="form-select" name="success" id="success">')
        html.append('<option value="">All</option>')
        html.append('<option value="true">Successful</option>')
        html.append('<option value="false">Failed</option>')
        html.append('</select>')
        html.append('</div>')
        
        # Confidence range
        html.append('<div class="mb-3">')
        html.append('<label class="form-label">Minimum Confidence</label>')
        html.append('<input type="range" class="form-range" name="min_confidence" id="min_confidence" min="0" max="1" step="0.1" value="0">')
        html.append('<div class="d-flex justify-content-between">')
        html.append('<small>0%</small>')
        html.append('<small id="confidence_display">0%</small>')
        html.append('<small>100%</small>')
        html.append('</div>')
        html.append('</div>')
        
        # Date range
        html.append('<div class="mb-3">')
        html.append('<label class="form-label">Date Range</label>')
        html.append('<div class="row">')
        html.append('<div class="col">')
        html.append('<input type="datetime-local" class="form-control" name="date_from" id="date_from">')
        html.append('</div>')
        html.append('<div class="col">')
        html.append('<input type="datetime-local" class="form-control" name="date_to" id="date_to">')
        html.append('</div>')
        html.append('</div>')
        
        # Quick date presets
        html.append('<div class="btn-group w-100 mt-2" role="group">')
        html.append('<button type="button" class="btn btn-outline-secondary btn-sm" onclick="setDatePreset(\'1h\')">1H</button>')
        html.append('<button type="button" class="btn btn-outline-secondary btn-sm" onclick="setDatePreset(\'24h\')">24H</button>')
        html.append('<button type="button" class="btn btn-outline-secondary btn-sm" onclick="setDatePreset(\'7d\')">7D</button>')
        html.append('<button type="button" class="btn btn-outline-secondary btn-sm" onclick="setDatePreset(\'30d\')">30D</button>')
        html.append('</div>')
        html.append('</div>')
        
        # Source IP filter
        html.append('<div class="mb-3">')
        html.append('<label class="form-label">Source IP</label>')
        html.append('<input type="text" class="form-control" name="source_ip" id="source_ip" placeholder="192.168.1.1 or 192.168.1.0/24">')
        html.append('</div>')
        
        # Target URL filter
        html.append('<div class="mb-3">')
        html.append('<label class="form-label">Target URL</label>')
        html.append('<input type="text" class="form-control" name="target_url" id="target_url" placeholder="example.com or http://example.com/path">')
        html.append('</div>')
        
        # Filter buttons
        html.append('<div class="d-grid gap-2">')
        html.append('<button type="button" class="btn btn-primary" onclick="applyFilters()">Apply Filters</button>')
        html.append('<button type="button" class="btn btn-outline-secondary" onclick="clearFilters()">Clear All</button>')
        html.append('</div>')
        
        html.append('</form>')
        html.append('</div>')
        
        # Add JavaScript for filter functionality
        html.append('''
        <script>
        // Update confidence display
        document.getElementById('min_confidence').addEventListener('input', function() {
            const value = (this.value * 100).toFixed(0);
            document.getElementById('confidence_display').textContent = value + '%';
        });
        
        // Set date presets
        function setDatePreset(preset) {
            const now = new Date();
            let fromDate;
            
            switch(preset) {
                case '1h':
                    fromDate = new Date(now - 60 * 60 * 1000);
                    break;
                case '24h':
                    fromDate = new Date(now - 24 * 60 * 60 * 1000);
                    break;
                case '7d':
                    fromDate = new Date(now - 7 * 24 * 60 * 60 * 1000);
                    break;
                case '30d':
                    fromDate = new Date(now - 30 * 24 * 60 * 60 * 1000);
                    break;
                default:
                    fromDate = new Date(now - 24 * 60 * 60 * 1000);
            }
            
            document.getElementById('date_from').value = fromDate.toISOString().slice(0, 16);
            document.getElementById('date_to').value = now.toISOString().slice(0, 16);
        }
        
        // Apply filters
        function applyFilters() {
            const formData = new FormData(document.getElementById('filterForm'));
            const filters = {};
            
            for (let [key, value] of formData.entries()) {
                if (value && value.trim() !== '') {
                    if (key === 'success') {
                        filters[key] = value === 'true';
                    } else if (key === 'min_confidence') {
                        filters[key] = parseFloat(value);
                    } else {
                        filters[key] = value;
                    }
                }
            }
            
            // Trigger filter application (would be implemented by parent component)
            if (window.onFiltersApplied) {
                window.onFiltersApplied(filters);
            }
            
            console.log('Applying filters:', filters);
        }
        
        // Clear all filters
        function clearFilters() {
            document.getElementById('filterForm').reset();
            document.getElementById('confidence_display').textContent = '0%';
            
            // Trigger filter clear
            if (window.onFiltersCleared) {
                window.onFiltersCleared();
            }
            
            console.log('Filters cleared');
        }
        </script>
        ''')
        
        return '\n'.join(html)
    
    def parse_filters(self, filter_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Parse and validate filter data.
        
        Args:
            filter_data: Raw filter data from form
            
        Returns:
            Processed filter dictionary
        """
        processed_filters = {}
        
        # Attack type filter
        if filter_data.get('attack_type'):
            attack_type = filter_data['attack_type']
            if attack_type in self.available_filters['attack_type']['options']:
                processed_filters['attack_type'] = attack_type
        
        # Severity filter
        if filter_data.get('severity'):
            severity = filter_data['severity']
            if severity in self.available_filters['severity']['options']:
                processed_filters['severity'] = severity
        
        # Success filter
        if 'success' in filter_data:
            success_value = filter_data['success']
            if isinstance(success_value, bool):
                processed_filters['success'] = success_value
            elif isinstance(success_value, str):
                processed_filters['success'] = success_value.lower() == 'true'
        
        # Confidence filter
        if filter_data.get('min_confidence') is not None:
            try:
                confidence = float(filter_data['min_confidence'])
                if 0.0 <= confidence <= 1.0:
                    processed_filters['min_confidence'] = confidence
            except (ValueError, TypeError):
                pass
        
        # Date range filters
        if filter_data.get('date_from'):
            try:
                date_from = datetime.fromisoformat(filter_data['date_from'])
                processed_filters['date_from'] = date_from.isoformat()
            except (ValueError, TypeError):
                pass
        
        if filter_data.get('date_to'):
            try:
                date_to = datetime.fromisoformat(filter_data['date_to'])
                processed_filters['date_to'] = date_to.isoformat()
            except (ValueError, TypeError):
                pass
        
        # Source IP filter
        if filter_data.get('source_ip'):
            source_ip = filter_data['source_ip'].strip()
            if source_ip:
                processed_filters['source_ip'] = source_ip
        
        # Target URL filter
        if filter_data.get('target_url'):
            target_url = filter_data['target_url'].strip()
            if target_url:
                processed_filters['target_url'] = target_url
        
        self.active_filters = processed_filters
        return processed_filters
    
    def apply_filters_to_data(self, data: List[Dict[str, Any]], 
                             filters: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Apply filters to a dataset.
        
        Args:
            data: List of data records
            filters: Filter criteria
            
        Returns:
            Filtered data list
        """
        filtered_data = data.copy()
        
        # Apply attack type filter
        if filters.get('attack_type'):
            filtered_data = [
                record for record in filtered_data
                if record.get('attack_type') == filters['attack_type']
            ]
        
        # Apply severity filter
        if filters.get('severity'):
            filtered_data = [
                record for record in filtered_data
                if record.get('severity') == filters['severity']
            ]
        
        # Apply success filter
        if 'success' in filters:
            filtered_data = [
                record for record in filtered_data
                if record.get('success') == filters['success']
            ]
        
        # Apply confidence filter
        if filters.get('min_confidence') is not None:
            min_conf = filters['min_confidence']
            filtered_data = [
                record for record in filtered_data
                if record.get('confidence', 0) >= min_conf
            ]
        
        # Apply date range filters
        if filters.get('date_from') or filters.get('date_to'):
            date_filtered = []
            for record in filtered_data:
                timestamp_str = record.get('timestamp', '')
                try:
                    timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
                    
                    if filters.get('date_from'):
                        date_from = datetime.fromisoformat(filters['date_from'])
                        if timestamp < date_from:
                            continue
                    
                    if filters.get('date_to'):
                        date_to = datetime.fromisoformat(filters['date_to'])
                        if timestamp > date_to:
                            continue
                    
                    date_filtered.append(record)
                except (ValueError, AttributeError):
                    continue
            
            filtered_data = date_filtered
        
        # Apply source IP filter
        if filters.get('source_ip'):
            source_ip_filter = filters['source_ip']
            if '/' in source_ip_filter:
                # CIDR notation
                filtered_data = [
                    record for record in filtered_data
                    if self._ip_in_cidr(record.get('source_ip', ''), source_ip_filter)
                ]
            else:
                # Exact IP or partial match
                filtered_data = [
                    record for record in filtered_data
                    if source_ip_filter in record.get('source_ip', '')
                ]
        
        # Apply target URL filter
        if filters.get('target_url'):
            url_filter = filters['target_url'].lower()
            filtered_data = [
                record for record in filtered_data
                if url_filter in record.get('url', '').lower()
            ]
        
        return filtered_data
    
    def _ip_in_cidr(self, ip: str, cidr: str) -> bool:
        """Check if IP address is in CIDR range."""
        try:
            import ipaddress
            return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
        except (ValueError, TypeError):
            return False
    
    def get_filter_summary(self) -> Dict[str, Any]:
        """Get summary of active filters."""
        summary = {
            'active_filter_count': len(self.active_filters),
            'active_filters': self.active_filters.copy(),
            'filter_descriptions': []
        }
        
        for key, value in self.active_filters.items():
            if key == 'attack_type':
                summary['filter_descriptions'].append(f"Attack Type: {value.replace('_', ' ').title()}")
            elif key == 'severity':
                summary['filter_descriptions'].append(f"Severity: {value.title()}")
            elif key == 'success':
                status = "Successful" if value else "Failed"
                summary['filter_descriptions'].append(f"Status: {status}")
            elif key == 'min_confidence':
                summary['filter_descriptions'].append(f"Min Confidence: {value*100:.0f}%")
            elif key in ['date_from', 'date_to']:
                continue  # Handle date range separately
            else:
                summary['filter_descriptions'].append(f"{key.replace('_', ' ').title()}: {value}")
        
        # Handle date range
        if 'date_from' in self.active_filters or 'date_to' in self.active_filters:
            date_desc = "Date Range: "
            if 'date_from' in self.active_filters:
                date_desc += f"from {self.active_filters['date_from']}"
            if 'date_to' in self.active_filters:
                date_desc += f" to {self.active_filters['date_to']}"
            summary['filter_descriptions'].append(date_desc)
        
        return summary


def main():
    """Test the filter functionality."""
    filter_manager = FilterManager()
    
    # Test HTML generation
    html = filter_manager.get_filter_html()
    print("Filter HTML generated successfully")
    
    # Test filter parsing
    test_filters = {
        'attack_type': 'sql_injection',
        'severity': 'high',
        'success': 'true',
        'min_confidence': '0.8'
    }
    
    parsed = filter_manager.parse_filters(test_filters)
    print(f"Parsed filters: {parsed}")
    
    # Test filter summary
    summary = filter_manager.get_filter_summary()
    print(f"Filter summary: {summary}")


if __name__ == "__main__":
    main()
