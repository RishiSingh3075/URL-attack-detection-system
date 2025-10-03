"""
Results Exporter Module

This module provides functionality to export analysis results in various formats
including CSV, JSON, XML, HTML, and PDF.

Classes:
    ResultsExporter: Main export functionality
    ExportFormat: Supported export formats
    ReportGenerator: Generate formatted reports
"""

import csv
import json
import xml.etree.ElementTree as ET
import os
import logging
from datetime import datetime
from typing import List, Dict, Any, Optional, Union
from enum import Enum
from pathlib import Path


class ExportFormat(Enum):
    """Supported export formats."""
    CSV = "csv"
    JSON = "json"
    XML = "xml"
    HTML = "html"
    PDF = "pdf"
    EXCEL = "xlsx"


class ResultsExporter:
    """
    Main results exporter with support for multiple output formats.
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the results exporter.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Export settings
        self.output_directory = self.config.get('output_directory', 'exports')
        self.include_metadata = self.config.get('include_metadata', True)
        self.compress_output = self.config.get('compress_output', False)
        self.max_file_size_mb = self.config.get('max_file_size_mb', 100)
        
        # Create output directory
        os.makedirs(self.output_directory, exist_ok=True)
    
    def export_results(self, data: Union[List[Dict], Dict], 
                      format_type: ExportFormat,
                      filename: str = None,
                      metadata: Dict[str, Any] = None) -> str:
        """
        Export results in the specified format.
        
        Args:
            data: Data to export
            format_type: Export format
            filename: Output filename (optional)
            metadata: Additional metadata to include
            
        Returns:
            Path to the exported file
        """
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"export_{timestamp}.{format_type.value}"
        
        filepath = os.path.join(self.output_directory, filename)
        
        self.logger.info(f"Exporting data to {filepath} in {format_type.value} format")
        
        try:
            if format_type == ExportFormat.CSV:
                filepath = self._export_csv(data, filepath, metadata)
            elif format_type == ExportFormat.JSON:
                filepath = self._export_json(data, filepath, metadata)
            elif format_type == ExportFormat.XML:
                filepath = self._export_xml(data, filepath, metadata)
            elif format_type == ExportFormat.HTML:
                filepath = self._export_html(data, filepath, metadata)
            elif format_type == ExportFormat.PDF:
                filepath = self._export_pdf(data, filepath, metadata)
            elif format_type == ExportFormat.EXCEL:
                filepath = self._export_excel(data, filepath, metadata)
            else:
                raise ValueError(f"Unsupported export format: {format_type}")
            
            # Compress if requested
            if self.compress_output:
                filepath = self._compress_file(filepath)
            
            self.logger.info(f"Successfully exported data to {filepath}")
            return filepath
            
        except Exception as e:
            self.logger.error(f"Error exporting data: {e}")
            raise
    
    def _export_csv(self, data: Union[List[Dict], Dict], 
                   filepath: str, metadata: Dict[str, Any] = None) -> str:
        """Export data to CSV format."""
        # Convert single dict to list
        if isinstance(data, dict):
            if 'records' in data:
                records = data['records']
            else:
                records = [data]
        else:
            records = data
        
        if not records:
            self.logger.warning("No data to export to CSV")
            return filepath
        
        with open(filepath, 'w', newline='', encoding='utf-8') as csvfile:
            # Write metadata as comments if included
            if self.include_metadata and metadata:
                for key, value in metadata.items():
                    csvfile.write(f"# {key}: {value}\n")
                csvfile.write("\n")
            
            # Determine fieldnames from first record
            if records:
                fieldnames = list(records[0].keys())
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                
                writer.writeheader()
                for record in records:
                    # Convert complex objects to strings
                    csv_record = {}
                    for key, value in record.items():
                        if isinstance(value, (dict, list)):
                            csv_record[key] = json.dumps(value)
                        else:
                            csv_record[key] = str(value) if value is not None else ""
                    writer.writerow(csv_record)
        
        return filepath
    
    def _export_json(self, data: Union[List[Dict], Dict], 
                    filepath: str, metadata: Dict[str, Any] = None) -> str:
        """Export data to JSON format."""
        export_data = {}
        
        # Add metadata
        if self.include_metadata:
            export_data['metadata'] = {
                'export_timestamp': datetime.now().isoformat(),
                'export_format': 'json',
                'exporter_version': '1.0.0',
                **(metadata or {})
            }
        
        # Add main data
        if isinstance(data, dict):
            export_data.update(data)
        else:
            export_data['records'] = data
        
        with open(filepath, 'w', encoding='utf-8') as jsonfile:
            json.dump(export_data, jsonfile, indent=2, default=str, ensure_ascii=False)
        
        return filepath
    
    def _export_xml(self, data: Union[List[Dict], Dict], 
                   filepath: str, metadata: Dict[str, Any] = None) -> str:
        """Export data to XML format."""
        root = ET.Element("export")
        
        # Add metadata
        if self.include_metadata:
            metadata_elem = ET.SubElement(root, "metadata")
            
            # Default metadata
            ET.SubElement(metadata_elem, "export_timestamp").text = datetime.now().isoformat()
            ET.SubElement(metadata_elem, "export_format").text = "xml"
            ET.SubElement(metadata_elem, "exporter_version").text = "1.0.0"
            
            # Custom metadata
            if metadata:
                for key, value in metadata.items():
                    ET.SubElement(metadata_elem, key).text = str(value)
        
        # Add data
        data_elem = ET.SubElement(root, "data")
        
        if isinstance(data, dict):
            self._dict_to_xml(data, data_elem)
        else:
            records_elem = ET.SubElement(data_elem, "records")
            for i, record in enumerate(data):
                record_elem = ET.SubElement(records_elem, "record", id=str(i))
                self._dict_to_xml(record, record_elem)
        
        # Write XML file
        tree = ET.ElementTree(root)
        tree.write(filepath, encoding='utf-8', xml_declaration=True)
        
        return filepath
    
    def _dict_to_xml(self, data: Dict[str, Any], parent: ET.Element):
        """Convert dictionary to XML elements."""
        for key, value in data.items():
            # Clean key name for XML
            clean_key = str(key).replace(' ', '_').replace('-', '_')
            
            if isinstance(value, dict):
                child = ET.SubElement(parent, clean_key)
                self._dict_to_xml(value, child)
            elif isinstance(value, list):
                for item in value:
                    child = ET.SubElement(parent, clean_key)
                    if isinstance(item, dict):
                        self._dict_to_xml(item, child)
                    else:
                        child.text = str(item)
            else:
                child = ET.SubElement(parent, clean_key)
                child.text = str(value) if value is not None else ""
    
    def _export_html(self, data: Union[List[Dict], Dict], 
                    filepath: str, metadata: Dict[str, Any] = None) -> str:
        """Export data to HTML format."""
        html_content = self._generate_html_report(data, metadata)
        
        with open(filepath, 'w', encoding='utf-8') as htmlfile:
            htmlfile.write(html_content)
        
        return filepath
    
    def _generate_html_report(self, data: Union[List[Dict], Dict], 
                             metadata: Dict[str, Any] = None) -> str:
        """Generate HTML report content."""
        html = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>URL Attack Detection Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .header { background-color: #f4f4f4; padding: 20px; border-radius: 5px; }
        .metadata { background-color: #e9ecef; padding: 15px; margin: 20px 0; border-radius: 5px; }
        table { border-collapse: collapse; width: 100%; margin: 20px 0; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #f8f9fa; }
        .high { background-color: #ffebee; }
        .medium { background-color: #fff3e0; }
        .low { background-color: #e8f5e8; }
        .critical { background-color: #ffcdd2; }
    </style>
</head>
<body>
    <div class="header">
        <h1>URL Attack Detection Report</h1>
        <p>Generated on: """ + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + """</p>
    </div>
"""
        
        # Add metadata section
        if self.include_metadata and metadata:
            html += '<div class="metadata"><h2>Report Metadata</h2><ul>'
            for key, value in metadata.items():
                html += f'<li><strong>{key}:</strong> {value}</li>'
            html += '</ul></div>'
        
        # Add data table
        if isinstance(data, dict):
            if 'records' in data:
                records = data['records']
            else:
                records = [data]
        else:
            records = data
        
        if records:
            html += '<h2>Detection Results</h2>'
            html += '<table>'
            
            # Table header
            headers = list(records[0].keys())
            html += '<tr>'
            for header in headers:
                html += f'<th>{header.replace("_", " ").title()}</th>'
            html += '</tr>'
            
            # Table rows
            for record in records:
                severity_class = record.get('severity', '').lower()
                html += f'<tr class="{severity_class}">'
                for header in headers:
                    value = record.get(header, '')
                    if isinstance(value, (dict, list)):
                        value = json.dumps(value, default=str)
                    html += f'<td>{str(value)}</td>'
                html += '</tr>'
            
            html += '</table>'
        
        html += """
</body>
</html>"""
        
        return html
    
    def _export_pdf(self, data: Union[List[Dict], Dict], 
                   filepath: str, metadata: Dict[str, Any] = None) -> str:
        """Export data to PDF format."""
        try:
            from reportlab.lib.pagesizes import letter, A4
            from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.lib import colors
            
            doc = SimpleDocTemplate(filepath, pagesize=A4)
            styles = getSampleStyleSheet()
            story = []
            
            # Title
            title = Paragraph("URL Attack Detection Report", styles['Title'])
            story.append(title)
            story.append(Spacer(1, 12))
            
            # Metadata
            if self.include_metadata and metadata:
                story.append(Paragraph("Report Metadata", styles['Heading2']))
                for key, value in metadata.items():
                    story.append(Paragraph(f"<b>{key}:</b> {value}", styles['Normal']))
                story.append(Spacer(1, 12))
            
            # Data table
            if isinstance(data, dict):
                if 'records' in data:
                    records = data['records']
                else:
                    records = [data]
            else:
                records = data
            
            if records:
                story.append(Paragraph("Detection Results", styles['Heading2']))
                
                # Create table data
                headers = list(records[0].keys())
                table_data = [headers]
                
                for record in records[:50]:  # Limit to first 50 records for PDF
                    row = []
                    for header in headers:
                        value = record.get(header, '')
                        if isinstance(value, (dict, list)):
                            value = str(value)[:50] + "..." if len(str(value)) > 50 else str(value)
                        row.append(str(value))
                    table_data.append(row)
                
                # Create table
                table = Table(table_data)
                table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                
                story.append(table)
            
            # Build PDF
            doc.build(story)
            
        except ImportError:
            self.logger.error("ReportLab not available. Cannot export to PDF.")
            # Fallback to HTML
            html_filepath = filepath.replace('.pdf', '.html')
            return self._export_html(data, html_filepath, metadata)
        
        return filepath
    
    def _export_excel(self, data: Union[List[Dict], Dict], 
                     filepath: str, metadata: Dict[str, Any] = None) -> str:
        """Export data to Excel format."""
        try:
            import pandas as pd
            
            # Convert data to DataFrame
            if isinstance(data, dict):
                if 'records' in data:
                    df = pd.DataFrame(data['records'])
                else:
                    df = pd.DataFrame([data])
            else:
                df = pd.DataFrame(data)
            
            # Create Excel writer
            with pd.ExcelWriter(filepath, engine='openpyxl') as writer:
                # Write main data
                df.to_excel(writer, sheet_name='Detection Results', index=False)
                
                # Write metadata if included
                if self.include_metadata and metadata:
                    metadata_df = pd.DataFrame(list(metadata.items()), 
                                             columns=['Property', 'Value'])
                    metadata_df.to_excel(writer, sheet_name='Metadata', index=False)
            
        except ImportError:
            self.logger.error("Pandas/openpyxl not available. Cannot export to Excel.")
            # Fallback to CSV
            csv_filepath = filepath.replace('.xlsx', '.csv')
            return self._export_csv(data, csv_filepath, metadata)
        
        return filepath
    
    def _compress_file(self, filepath: str) -> str:
        """Compress the exported file."""
        try:
            import gzip
            import shutil
            
            compressed_filepath = filepath + '.gz'
            
            with open(filepath, 'rb') as f_in:
                with gzip.open(compressed_filepath, 'wb') as f_out:
                    shutil.copyfileobj(f_in, f_out)
            
            # Remove original file
            os.remove(filepath)
            
            return compressed_filepath
            
        except Exception as e:
            self.logger.error(f"Error compressing file: {e}")
            return filepath
    
    def export_multiple_formats(self, data: Union[List[Dict], Dict],
                               formats: List[ExportFormat],
                               base_filename: str = None,
                               metadata: Dict[str, Any] = None) -> List[str]:
        """
        Export data in multiple formats.
        
        Args:
            data: Data to export
            formats: List of export formats
            base_filename: Base filename (without extension)
            metadata: Additional metadata
            
        Returns:
            List of exported file paths
        """
        if base_filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            base_filename = f"export_{timestamp}"
        
        exported_files = []
        
        for format_type in formats:
            try:
                filename = f"{base_filename}.{format_type.value}"
                filepath = self.export_results(data, format_type, filename, metadata)
                exported_files.append(filepath)
            except Exception as e:
                self.logger.error(f"Error exporting to {format_type.value}: {e}")
        
        return exported_files
    
    def get_stats(self) -> Dict[str, Any]:
        """Get exporter statistics."""
        return {
            'output_directory': self.output_directory,
            'include_metadata': self.include_metadata,
            'compress_output': self.compress_output,
            'max_file_size_mb': self.max_file_size_mb,
            'supported_formats': [f.value for f in ExportFormat],
        }


def main():
    """
    Main function for testing the results exporter.
    """
    # Sample data
    sample_data = [
        {
            'timestamp': '2024-10-02T14:30:15',
            'attack_type': 'sql_injection',
            'severity': 'high',
            'source_ip': '192.168.1.100',
            'target_url': 'http://example.com/login',
            'confidence': 0.95,
            'success': False
        },
        {
            'timestamp': '2024-10-02T14:31:22',
            'attack_type': 'xss',
            'severity': 'medium',
            'source_ip': '10.0.0.50',
            'target_url': 'http://example.com/search',
            'confidence': 0.78,
            'success': True
        }
    ]
    
    metadata = {
        'analysis_duration': '5.2 seconds',
        'total_urls_analyzed': 1500,
        'detection_engine_version': '1.0.0'
    }
    
    # Create exporter
    exporter = ResultsExporter({'output_directory': 'test_exports'})
    
    # Test multiple format export
    formats = [ExportFormat.CSV, ExportFormat.JSON, ExportFormat.HTML]
    exported_files = exporter.export_multiple_formats(
        sample_data, formats, "test_export", metadata
    )
    
    print(f"Exported files: {exported_files}")


if __name__ == "__main__":
    main()
