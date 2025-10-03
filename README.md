# URL Attack Detection System

A comprehensive cybersecurity system designed to detect and analyze URL-based attacks over HTTP traffic. This system provides real-time detection, dataset generation, and visualization capabilities for various attack vectors commonly seen in web applications.

## 🔍 Overview

The URL Attack Detection System is an advanced security tool that combines machine learning, pattern recognition, and network traffic analysis to identify malicious URL patterns and attack attempts. It supports both proactive threat hunting through simulated datasets and reactive analysis of live network traffic.

## 🎯 Supported Attack Types

### Primary Attack Vectors
1. **Typosquatting** - Detection of domain name variations and similar-looking domains
2. **SQL Injection** - Identification of SQL injection attempts in URL parameters
3. **Cross-Site Scripting (XSS)** - Detection of reflected and stored XSS attacks
4. **Directory Traversal** - Identification of path traversal attempts
5. **Command Injection** - Detection of OS command injection attempts
6. **Server-Side Request Forgery (SSRF)** - Identification of SSRF attack patterns
7. **Local/Remote File Inclusion (LFI/RFI)** - Detection of file inclusion attacks
8. **Brute Force/Credential Stuffing** - Identification of authentication attacks
9. **HTTP Parameter Pollution** - Detection of parameter pollution attempts
10. **XML External Entity (XXE)** - Identification of XXE injection attacks
11. **Web Shell Uploads** - Detection of malicious file upload attempts

### Attack Classification
- **Attack Attempts**: Potential malicious requests that were blocked or failed
- **Successful Attacks**: Confirmed successful exploitation attempts
- **Severity Scoring**: Risk assessment based on attack type and context

## 🏗️ System Architecture

```
URL-Attack-Detection-System/
├── src/
│   ├── data_generation/     # Simulated attack dataset generation
│   ├── attack_detection/    # Core detection algorithms
│   ├── pcap_ingestion/      # Network traffic analysis
│   ├── utils/               # Shared utilities and helpers
│   └── gui/                 # Web-based dashboard interface
├── data/
│   ├── raw/                 # Original PCAP files and logs
│   ├── processed/           # Cleaned and normalized data
│   └── simulated/           # Generated attack datasets
├── config/                  # Configuration files
├── notebooks/               # Analysis and research notebooks
└── tests/                   # Unit and integration tests
```

## 🚀 Features

### Core Capabilities
- **Real-time Detection**: Live analysis of HTTP traffic for attack patterns
- **Batch Processing**: Analysis of stored PCAP files and log data
- **Dataset Generation**: Automated creation of training datasets using industry tools
- **Multi-format Export**: Results export in CSV, JSON, and custom formats
- **Advanced Filtering**: Query by attack type, IP address, time range, and success status

### Dataset Generation Tools
- **SQLmap Integration**: Automated SQL injection attack simulation
- **Burp Suite Simulation**: Web application security testing scenarios
- **XSStrike/Commix**: XSS and command injection attack generation
- **Custom Pattern Generation**: Proprietary attack signature creation

### Visualization & Analysis
- **Interactive Dashboard**: Real-time monitoring and historical analysis
- **Attack Timeline**: Chronological view of security events
- **Geolocation Mapping**: Geographic distribution of attack sources
- **Statistical Reports**: Comprehensive attack pattern analysis

## 📋 Prerequisites

### System Requirements
- Python 3.8 or higher
- 4GB+ RAM (8GB recommended for large datasets)
- 10GB+ available disk space
- Network capture permissions (for live monitoring)

### External Tools (Optional)
- **SQLmap**: For SQL injection simulation
- **Burp Suite**: For comprehensive web security testing
- **XSStrike**: For XSS attack generation
- **Commix**: For command injection testing

## 🛠️ Installation

### Quick Start
```bash
# Clone the repository
git clone https://github.com/your-username/URL-Attack-Detection-System.git
cd URL-Attack-Detection-System

# Install dependencies
pip install -r requirements.txt

# Run setup
python setup.py install

# Start the system
python src/gui/app.py
```

### Development Installation
```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install in development mode
pip install -e .

# Install development dependencies
pip install -r requirements-dev.txt
```

## 📖 Usage Examples

### Basic Detection
```python
from src.attack_detection import AttackDetector

# Initialize detector
detector = AttackDetector()

# Analyze a URL
result = detector.analyze_url("http://example.com/search?q=<script>alert('xss')</script>")
print(f"Attack Type: {result.attack_type}")
print(f"Severity: {result.severity}")
print(f"Confidence: {result.confidence}")
```

### PCAP File Analysis
```python
from src.pcap_ingestion import PcapAnalyzer

# Analyze network capture
analyzer = PcapAnalyzer()
results = analyzer.process_file("data/raw/network_traffic.pcap")

# Export results
analyzer.export_results(results, "data/processed/analysis_results.csv")
```

### Dataset Generation
```python
from src.data_generation import DatasetGenerator

# Generate SQLi attack dataset
generator = DatasetGenerator()
dataset = generator.generate_sqli_dataset(
    target_urls=["http://testsite.com/login", "http://testsite.com/search"],
    attack_count=1000
)

# Save dataset
dataset.save("data/simulated/sqli_attacks.csv")
```

### GUI Dashboard
```bash
# Start web interface
python src/gui/app.py

# Access dashboard at: http://localhost:5000
# Default credentials: admin/admin
```

## 🔧 Configuration

### Main Configuration (`config/config.yaml`)
```yaml
detection:
  sensitivity: medium  # low, medium, high
  real_time: true
  batch_size: 1000

data_sources:
  pcap_directory: "data/raw/"
  log_directory: "data/raw/logs/"
  
export:
  formats: ["csv", "json"]
  compression: true
  
gui:
  host: "0.0.0.0"
  port: 5000
  debug: false
```

### Attack Detection Settings
```yaml
attack_types:
  sql_injection:
    enabled: true
    confidence_threshold: 0.8
  xss:
    enabled: true
    confidence_threshold: 0.7
  # Additional attack type configurations...
```

## 📊 Data Export Formats

### CSV Export
```csv
timestamp,source_ip,target_url,attack_type,severity,success,confidence
2024-10-02 14:30:15,192.168.1.100,http://example.com/search?q='OR 1=1--,sql_injection,high,false,0.95
```

### JSON Export
```json
{
  "attack_id": "atk_001",
  "timestamp": "2024-10-02T14:30:15Z",
  "source": {
    "ip": "192.168.1.100",
    "geolocation": {"country": "US", "city": "New York"}
  },
  "target": {
    "url": "http://example.com/search",
    "parameters": {"q": "'OR 1=1--"}
  },
  "detection": {
    "attack_type": "sql_injection",
    "severity": "high",
    "confidence": 0.95,
    "success": false
  }
}
```

## 🧪 Testing

### Run Test Suite
```bash
# Run all tests
pytest tests/

# Run specific test categories
pytest tests/test_attack_detection.py
pytest tests/test_data_generation.py
pytest tests/test_pcap_ingestion.py

# Generate coverage report
pytest --cov=src tests/
```

### Performance Testing
```bash
# Benchmark detection speed
python tests/performance_tests.py

# Load testing for GUI
python tests/load_tests.py
```

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guidelines](CONTRIBUTING.md) for details.

### Development Workflow
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Code Standards
- Follow PEP 8 style guidelines
- Include comprehensive docstrings
- Add unit tests for new features
- Update documentation as needed

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🆘 Support

### Documentation
- [API Documentation](docs/api.md)
- [Configuration Guide](docs/configuration.md)
- [Troubleshooting](docs/troubleshooting.md)

### Community
- [Issues](https://github.com/your-username/URL-Attack-Detection-System/issues)
- [Discussions](https://github.com/your-username/URL-Attack-Detection-System/discussions)
- [Wiki](https://github.com/your-username/URL-Attack-Detection-System/wiki)

## 🔮 Roadmap

### Upcoming Features
- [ ] Machine Learning model integration
- [ ] Real-time alerting system
- [ ] API endpoint protection
- [ ] Cloud deployment templates
- [ ] Advanced threat intelligence integration

### Version History
- **v1.0.0** - Initial release with core detection capabilities
- **v1.1.0** - Added GUI dashboard and export functionality
- **v1.2.0** - Enhanced dataset generation tools
- **v2.0.0** - Real-time monitoring and improved accuracy

---

**Disclaimer**: This tool is intended for educational and authorized security testing purposes only. Users are responsible for ensuring compliance with applicable laws and regulations.
