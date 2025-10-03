"""
Attack Table Component

This module provides table functionality for displaying attack detection results
with sorting, filtering, and pagination capabilities.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime


class AttackTableManager:
    """Manage attack result tables with filtering and sorting."""
    
    def __init__(self):
        """Initialize the attack table manager."""
        self.data = []
        self.filtered_data = []
        self.current_filters = {}
        self.sort_column = 'timestamp'
        self.sort_direction = 'desc'
    
    def set_data(self, attack_results: List[Dict[str, Any]]):
        """Set the attack results data."""
        self.data = attack_results
        self.filtered_data = attack_results.copy()
    
    def apply_filters(self, filters: Dict[str, Any]):
        """Apply filters to the data."""
        self.current_filters = filters
        self.filtered_data = self.data.copy()
        
        # Apply attack type filter
        if filters.get('attack_type'):
            self.filtered_data = [
                row for row in self.filtered_data 
                if row.get('attack_type') == filters['attack_type']
            ]
        
        # Apply severity filter
        if filters.get('severity'):
            self.filtered_data = [
                row for row in self.filtered_data 
                if row.get('severity') == filters['severity']
            ]
        
        # Apply success status filter
        if 'success' in filters:
            self.filtered_data = [
                row for row in self.filtered_data 
                if row.get('success') == filters['success']
            ]
        
        # Apply date range filter
        if filters.get('date_from') or filters.get('date_to'):
            date_from = filters.get('date_from')
            date_to = filters.get('date_to')
            
            filtered = []
            for row in self.filtered_data:
                timestamp_str = row.get('timestamp', '')
                try:
                    timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
                    
                    if date_from and timestamp < datetime.fromisoformat(date_from):
                        continue
                    if date_to and timestamp > datetime.fromisoformat(date_to):
                        continue
                    
                    filtered.append(row)
                except (ValueError, AttributeError):
                    continue
            
            self.filtered_data = filtered
    
    def sort_data(self, column: str, direction: str = 'asc'):
        """Sort the filtered data."""
        self.sort_column = column
        self.sort_direction = direction
        
        reverse = direction == 'desc'
        
        try:
            self.filtered_data.sort(
                key=lambda x: x.get(column, ''),
                reverse=reverse
            )
        except TypeError:
            # Handle mixed types by converting to string
            self.filtered_data.sort(
                key=lambda x: str(x.get(column, '')),
                reverse=reverse
            )
    
    def get_paginated_data(self, page: int = 1, per_page: int = 20) -> Dict[str, Any]:
        """Get paginated data."""
        total_items = len(self.filtered_data)
        total_pages = (total_items + per_page - 1) // per_page
        
        start_idx = (page - 1) * per_page
        end_idx = start_idx + per_page
        
        page_data = self.filtered_data[start_idx:end_idx]
        
        return {
            'data': page_data,
            'pagination': {
                'current_page': page,
                'per_page': per_page,
                'total_items': total_items,
                'total_pages': total_pages,
                'has_prev': page > 1,
                'has_next': page < total_pages,
                'prev_page': page - 1 if page > 1 else None,
                'next_page': page + 1 if page < total_pages else None,
            }
        }
    
    def get_table_html(self, page: int = 1, per_page: int = 20) -> str:
        """Generate HTML table for the attack results."""
        paginated = self.get_paginated_data(page, per_page)
        data = paginated['data']
        pagination = paginated['pagination']
        
        if not data:
            return '<div class="alert alert-info">No attack results found.</div>'
        
        # Start building HTML
        html = ['<div class="table-responsive">']
        html.append('<table class="table table-striped table-hover">')
        
        # Table header
        headers = ['Timestamp', 'Attack Type', 'Severity', 'Source IP', 'Target URL', 'Success', 'Confidence', 'Actions']
        html.append('<thead class="table-dark">')
        html.append('<tr>')
        for header in headers:
            column_key = header.lower().replace(' ', '_')
            sort_icon = ''
            if self.sort_column == column_key:
                sort_icon = ' ↑' if self.sort_direction == 'asc' else ' ↓'
            
            html.append(f'<th><a href="#" onclick="sortTable(\'{column_key}\')">{header}{sort_icon}</a></th>')
        html.append('</tr>')
        html.append('</thead>')
        
        # Table body
        html.append('<tbody>')
        for i, row in enumerate(data):
            # Determine row class based on severity
            severity = row.get('severity', '').lower()
            row_class = {
                'critical': 'table-danger',
                'high': 'table-warning',
                'medium': 'table-info',
                'low': 'table-light'
            }.get(severity, '')
            
            html.append(f'<tr class="{row_class}">')
            
            # Timestamp
            timestamp = row.get('timestamp', '')
            if timestamp:
                try:
                    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    formatted_time = dt.strftime('%Y-%m-%d %H:%M:%S')
                except (ValueError, AttributeError):
                    formatted_time = timestamp
            else:
                formatted_time = 'N/A'
            html.append(f'<td>{formatted_time}</td>')
            
            # Attack Type
            attack_type = row.get('attack_type', 'Unknown')
            html.append(f'<td><span class="badge bg-primary">{attack_type}</span></td>')
            
            # Severity
            severity_badge_class = {
                'critical': 'bg-danger',
                'high': 'bg-warning',
                'medium': 'bg-info',
                'low': 'bg-secondary'
            }.get(severity, 'bg-secondary')
            html.append(f'<td><span class="badge {severity_badge_class}">{severity.title()}</span></td>')
            
            # Source IP
            source_ip = row.get('source_ip', 'N/A')
            html.append(f'<td>{source_ip}</td>')
            
            # Target URL
            target_url = row.get('url', 'N/A')
            if len(target_url) > 50:
                display_url = target_url[:50] + '...'
            else:
                display_url = target_url
            html.append(f'<td><span title="{target_url}">{display_url}</span></td>')
            
            # Success
            success = row.get('success', False)
            success_icon = '✅' if success else '❌'
            html.append(f'<td>{success_icon}</td>')
            
            # Confidence
            confidence = row.get('confidence', 0)
            confidence_percent = f"{confidence * 100:.1f}%"
            html.append(f'<td>{confidence_percent}</td>')
            
            # Actions
            row_id = row.get('id', i)
            html.append(f'''
                <td>
                    <button class="btn btn-sm btn-outline-primary" onclick="viewDetails({row_id})">
                        <i class="fas fa-eye"></i>
                    </button>
                    <button class="btn btn-sm btn-outline-danger" onclick="deleteRow({row_id})">
                        <i class="fas fa-trash"></i>
                    </button>
                </td>
            ''')
            
            html.append('</tr>')
        
        html.append('</tbody>')
        html.append('</table>')
        html.append('</div>')
        
        # Pagination
        if pagination['total_pages'] > 1:
            html.append('<nav aria-label="Table pagination">')
            html.append('<ul class="pagination justify-content-center">')
            
            # Previous button
            if pagination['has_prev']:
                html.append(f'<li class="page-item"><a class="page-link" href="#" onclick="loadPage({pagination["prev_page"]})">Previous</a></li>')
            else:
                html.append('<li class="page-item disabled"><span class="page-link">Previous</span></li>')
            
            # Page numbers (simplified - show current, prev, and next)
            for page_num in range(max(1, pagination['current_page'] - 2), 
                                min(pagination['total_pages'] + 1, pagination['current_page'] + 3)):
                if page_num == pagination['current_page']:
                    html.append(f'<li class="page-item active"><span class="page-link">{page_num}</span></li>')
                else:
                    html.append(f'<li class="page-item"><a class="page-link" href="#" onclick="loadPage({page_num})">{page_num}</a></li>')
            
            # Next button
            if pagination['has_next']:
                html.append(f'<li class="page-item"><a class="page-link" href="#" onclick="loadPage({pagination["next_page"]})">Next</a></li>')
            else:
                html.append('<li class="page-item disabled"><span class="page-link">Next</span></li>')
            
            html.append('</ul>')
            html.append('</nav>')
        
        # Table info
        html.append(f'<div class="text-muted small">Showing {len(data)} of {pagination["total_items"]} results</div>')
        
        return '\n'.join(html)
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get statistics for the current filtered data."""
        if not self.filtered_data:
            return {}
        
        stats = {
            'total_results': len(self.filtered_data),
            'successful_attacks': sum(1 for row in self.filtered_data if row.get('success', False)),
            'attack_types': {},
            'severities': {},
            'source_ips': {},
        }
        
        # Count by attack type
        for row in self.filtered_data:
            attack_type = row.get('attack_type', 'Unknown')
            stats['attack_types'][attack_type] = stats['attack_types'].get(attack_type, 0) + 1
        
        # Count by severity
        for row in self.filtered_data:
            severity = row.get('severity', 'Unknown')
            stats['severities'][severity] = stats['severities'].get(severity, 0) + 1
        
        # Count by source IP
        for row in self.filtered_data:
            source_ip = row.get('source_ip', 'Unknown')
            stats['source_ips'][source_ip] = stats['source_ips'].get(source_ip, 0) + 1
        
        stats['success_rate'] = (stats['successful_attacks'] / stats['total_results'] * 100) if stats['total_results'] > 0 else 0
        
        return stats


def main():
    """Test the attack table functionality."""
    # Sample data
    sample_data = [
        {
            'id': 1,
            'timestamp': '2024-10-02T14:30:15',
            'attack_type': 'sql_injection',
            'severity': 'high',
            'source_ip': '192.168.1.100',
            'url': 'http://example.com/login',
            'success': True,
            'confidence': 0.95
        },
        {
            'id': 2,
            'timestamp': '2024-10-02T14:35:22',
            'attack_type': 'xss',
            'severity': 'medium',
            'source_ip': '10.0.0.50',
            'url': 'http://example.com/search',
            'success': False,
            'confidence': 0.78
        }
    ]
    
    # Test table
    table = AttackTableManager()
    table.set_data(sample_data)
    
    # Test filtering
    table.apply_filters({'severity': 'high'})
    print(f"Filtered data: {len(table.filtered_data)} results")
    
    # Test sorting
    table.sort_data('confidence', 'desc')
    print(f"Sorted by confidence (desc)")
    
    # Test pagination
    paginated = table.get_paginated_data(page=1, per_page=10)
    print(f"Page 1: {len(paginated['data'])} results")
    
    # Test statistics
    stats = table.get_statistics()
    print(f"Statistics: {stats}")


if __name__ == "__main__":
    main()
