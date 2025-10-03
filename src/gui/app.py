"""
Main GUI Application

This module provides the main Flask web application for the URL Attack Detection System.
It includes routes for dashboard, analysis, and configuration management.

Routes:
    /: Main dashboard
    /upload: File upload interface
    /analyze: Real-time analysis
    /results: Analysis results
    /export: Data export functionality
    /config: Configuration management
    /api/*: REST API endpoints

Classes:
    URLDetectionApp: Main Flask application class
"""

import os
import json
import logging
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, flash
from flask_cors import CORS
from werkzeug.utils import secure_filename
import tempfile

# Import our modules
from ..attack_detection import AttackDetector
from ..pcap_ingestion import PcapAnalyzer
from ..data_generation import DatasetGenerator
from ..utils import SecurityLogger, ResultsExporter, ExportFormat, ConfigManager


class URLDetectionApp:
    """
    Main Flask application class for the URL Attack Detection System.
    """
    
    def __init__(self, config_file: str = None):
        """
        Initialize the Flask application.
        
        Args:
            config_file: Path to configuration file
        """
        self.app = Flask(__name__)
        self.app.secret_key = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
        
        # Enable CORS for API endpoints
        CORS(self.app, resources={r"/api/*": {"origins": "*"}})
        
        # Load configuration
        self.config_manager = ConfigManager(config_file)
        self.config = self.config_manager.config
        
        # Initialize components
        self.logger = SecurityLogger("URLDetectionApp", self.config.get('logging', {}))
        self.attack_detector = AttackDetector(self.config.get('detection', {}))
        self.pcap_analyzer = PcapAnalyzer(self.config.get('pcap_analysis', {}))
        self.dataset_generator = DatasetGenerator()
        self.exporter = ResultsExporter(self.config.get('export', {}))
        
        # Application settings
        self.upload_folder = self.config.get('gui', {}).get('upload_folder', 'uploads')
        self.max_file_size = self.config.get('gui', {}).get('max_file_size_mb', 100) * 1024 * 1024
        
        # Create upload directory
        os.makedirs(self.upload_folder, exist_ok=True)
        
        # Setup routes
        self._setup_routes()
        
        self.logger.info("URL Detection App initialized")
    
    def _setup_routes(self):
        """Setup Flask routes."""
        
        @self.app.route('/')
        def dashboard():
            """Main dashboard page."""
            return render_template('dashboard.html')
        
        @self.app.route('/upload')
        def upload_page():
            """File upload page."""
            return render_template('upload.html')
        
        @self.app.route('/analyze')
        def analyze_page():
            """Real-time analysis page."""
            return render_template('analyze.html')
        
        @self.app.route('/results')
        def results_page():
            """Results viewing page."""
            return render_template('results.html')
        
        @self.app.route('/config')
        def config_page():
            """Configuration management page."""
            return render_template('config.html', config=self.config)
        
        # API Routes
        @self.app.route('/api/analyze', methods=['POST'])
        def api_analyze():
            """API endpoint for URL analysis."""
            try:
                data = request.get_json()
                if not data or 'url' not in data:
                    return jsonify({'error': 'URL is required'}), 400
                
                url = data['url']
                
                # Analyze URL
                results = self.attack_detector.analyze_url(
                    url,
                    method=data.get('method', 'GET'),
                    headers=data.get('headers', {}),
                    body=data.get('body', '')
                )
                
                # Convert results to JSON-serializable format
                json_results = []
                for result in results:
                    json_results.append({
                        'attack_type': result.attack_type.value,
                        'severity': result.severity.value,
                        'confidence': result.confidence,
                        'description': result.description,
                        'evidence': result.evidence,
                        'parameter': result.parameter,
                        'payload': result.payload,
                        'timestamp': result.timestamp,
                    })
                
                # Log the analysis
                self.logger.info(
                    f"URL analysis completed",
                    url=url,
                    attacks_found=len(json_results),
                    source_ip=request.remote_addr
                )
                
                return jsonify({
                    'url': url,
                    'results': json_results,
                    'total_attacks': len(json_results),
                    'analysis_timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in URL analysis: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/upload', methods=['POST'])
        def api_upload():
            """API endpoint for file upload and analysis."""
            try:
                if 'file' not in request.files:
                    return jsonify({'error': 'No file provided'}), 400
                
                file = request.files['file']
                if file.filename == '':
                    return jsonify({'error': 'No file selected'}), 400
                
                # Validate file size
                if request.content_length > self.max_file_size:
                    return jsonify({'error': f'File too large. Max size: {self.max_file_size // (1024*1024)}MB'}), 400
                
                # Save uploaded file
                filename = secure_filename(file.filename)
                filepath = os.path.join(self.upload_folder, filename)
                file.save(filepath)
                
                # Analyze PCAP file
                if filename.lower().endswith(('.pcap', '.pcapng')):
                    results = self.pcap_analyzer.analyze_file(filepath)
                    
                    # Log the upload and analysis
                    self.logger.data_export(
                        'pcap_upload',
                        record_count=results.get('total_transactions', 0),
                        user=request.remote_addr,
                        filename=filename
                    )
                    
                    return jsonify({
                        'filename': filename,
                        'file_type': 'pcap',
                        'results': results,
                        'upload_timestamp': datetime.now().isoformat()
                    })
                else:
                    return jsonify({'error': 'Unsupported file type. Please upload PCAP files.'}), 400
                
            except Exception as e:
                self.logger.error(f"Error in file upload: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/export', methods=['POST'])
        def api_export():
            """API endpoint for data export."""
            try:
                data = request.get_json()
                if not data or 'data' not in data:
                    return jsonify({'error': 'Data is required'}), 400
                
                export_format = data.get('format', 'json')
                export_data = data['data']
                
                # Validate format
                try:
                    format_enum = ExportFormat(export_format.lower())
                except ValueError:
                    return jsonify({'error': f'Unsupported export format: {export_format}'}), 400
                
                # Generate filename
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"export_{timestamp}.{format_enum.value}"
                
                # Export data
                filepath = self.exporter.export_results(
                    export_data,
                    format_enum,
                    filename,
                    metadata={
                        'export_timestamp': datetime.now().isoformat(),
                        'exported_by': request.remote_addr,
                        'record_count': len(export_data) if isinstance(export_data, list) else 1
                    }
                )
                
                # Log the export
                self.logger.data_export(
                    export_format,
                    record_count=len(export_data) if isinstance(export_data, list) else 1,
                    user=request.remote_addr
                )
                
                return send_file(filepath, as_attachment=True)
                
            except Exception as e:
                self.logger.error(f"Error in data export: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/stats')
        def api_stats():
            """API endpoint for system statistics."""
            try:
                stats = {
                    'detection_engine': self.attack_detector.get_detector_stats(),
                    'pcap_analyzer': self.pcap_analyzer.parser.get_stats(),
                    'exporter': self.exporter.get_stats(),
                    'logger': self.logger.get_stats(),
                    'system': {
                        'uptime': 'N/A',  # Would implement uptime tracking
                        'total_analyses': 'N/A',  # Would implement counter
                        'files_processed': 'N/A',  # Would implement counter
                    }
                }
                
                return jsonify(stats)
                
            except Exception as e:
                self.logger.error(f"Error getting stats: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/config', methods=['GET', 'POST'])
        def api_config():
            """API endpoint for configuration management."""
            try:
                if request.method == 'GET':
                    return jsonify(self.config)
                
                elif request.method == 'POST':
                    new_config = request.get_json()
                    if not new_config:
                        return jsonify({'error': 'Configuration data is required'}), 400
                    
                    # Update configuration
                    self.config.update(new_config)
                    self.config_manager.config = self.config
                    
                    # Log configuration change
                    self.logger.security(
                        "Configuration updated via API",
                        source_ip=request.remote_addr,
                        changes=list(new_config.keys())
                    )
                    
                    return jsonify({'status': 'Configuration updated successfully'})
                
            except Exception as e:
                self.logger.error(f"Error in config management: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/generate-dataset', methods=['POST'])
        def api_generate_dataset():
            """API endpoint for dataset generation."""
            try:
                data = request.get_json()
                attack_types = data.get('attack_types', ['sql_injection', 'xss'])
                record_count = data.get('record_count', 100)
                
                # Generate dataset
                results = self.dataset_generator.generate_comprehensive_dataset()
                
                # Log dataset generation
                self.logger.info(
                    f"Dataset generated via API",
                    record_count=results['total_records'],
                    attack_types=results['attack_types_generated'],
                    source_ip=request.remote_addr
                )
                
                return jsonify({
                    'status': 'Dataset generated successfully',
                    'results': results
                })
                
            except Exception as e:
                self.logger.error(f"Error generating dataset: {e}")
                return jsonify({'error': str(e)}), 500
        
        # Error handlers
        @self.app.errorhandler(404)
        def not_found(error):
            return render_template('error.html', error_code=404, error_message="Page not found"), 404
        
        @self.app.errorhandler(500)
        def internal_error(error):
            return render_template('error.html', error_code=500, error_message="Internal server error"), 500
        
        @self.app.errorhandler(413)
        def too_large(error):
            return jsonify({'error': 'File too large'}), 413
    
    def run(self, host=None, port=None, debug=None):
        """
        Run the Flask application.
        
        Args:
            host: Host address
            port: Port number
            debug: Debug mode
        """
        # Get settings from config or use defaults
        host = host or self.config.get('gui', {}).get('host', '127.0.0.1')
        port = port or self.config.get('gui', {}).get('port', 5000)
        debug = debug or self.config.get('gui', {}).get('debug', False)
        
        self.logger.info(f"Starting URL Detection App on {host}:{port}")
        
        try:
            self.app.run(host=host, port=port, debug=debug)
        except Exception as e:
            self.logger.error(f"Error starting application: {e}")
            raise


def create_app(config_file: str = None) -> Flask:
    """
    Factory function to create Flask app.
    
    Args:
        config_file: Path to configuration file
        
    Returns:
        Flask application instance
    """
    app_instance = URLDetectionApp(config_file)
    return app_instance.app


def main():
    """
    Main function for running the application.
    """
    import argparse
    
    parser = argparse.ArgumentParser(description='URL Attack Detection System GUI')
    parser.add_argument('--config', '-c', help='Configuration file path')
    parser.add_argument('--host', default='127.0.0.1', help='Host address')
    parser.add_argument('--port', type=int, default=5000, help='Port number')
    parser.add_argument('--debug', action='store_true', help='Enable debug mode')
    
    args = parser.parse_args()
    
    # Create and run app
    app = URLDetectionApp(args.config)
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
