"""
Setup script for URL Attack Detection System.

This script configures the package for installation and distribution.
"""

from setuptools import setup, find_packages
import os

# Read README file
def read_readme():
    """Read README.md file for long description."""
    try:
        with open("README.md", "r", encoding="utf-8") as fh:
            return fh.read()
    except FileNotFoundError:
        return "URL Attack Detection System - A comprehensive cybersecurity tool for detecting URL-based attacks"

# Read requirements
def read_requirements():
    """Read requirements.txt file."""
    try:
        with open("requirements.txt", "r", encoding="utf-8") as fh:
            return [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        return []

setup(
    name="url-attack-detection-system",
    version="1.0.0",
    author="Security Research Team",
    author_email="security@example.com",
    description="A comprehensive cybersecurity system for detecting URL-based attacks over HTTP",
    long_description=read_readme(),
    long_description_content_type="text/markdown",
    url="https://github.com/your-username/URL-Attack-Detection-System",
    project_urls={
        "Bug Tracker": "https://github.com/your-username/URL-Attack-Detection-System/issues",
        "Documentation": "https://github.com/your-username/URL-Attack-Detection-System/wiki",
        "Source Code": "https://github.com/your-username/URL-Attack-Detection-System",
    },
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Internet :: WWW/HTTP",
        "Topic :: Security",
        "Topic :: Software Development :: Libraries :: Python Modules",
        "Topic :: System :: Monitoring",
        "Topic :: System :: Networking :: Monitoring",
    ],
    python_requires=">=3.8",
    install_requires=read_requirements(),
    extras_require={
        "dev": [
            "pytest>=7.4.3",
            "pytest-cov>=4.1.0",
            "pytest-mock>=3.12.0",
            "black>=23.11.0",
            "flake8>=6.1.0",
            "isort>=5.12.0",
        ],
        "docs": [
            "sphinx>=7.2.6",
            "sphinx-rtd-theme>=1.3.0",
        ],
        "ml": [
            "tensorflow>=2.15.0",
            "torch>=2.1.1",
            "transformers>=4.35.2",
        ],
    },
    include_package_data=True,
    package_data={
        "": ["*.yaml", "*.yml", "*.json", "*.txt"],
    },
    entry_points={
        "console_scripts": [
            "url-attack-detector=src.gui.app:main",
            "url-dataset-generator=src.data_generation.generate_dataset:main",
            "url-pcap-analyzer=src.pcap_ingestion.pcap_parser:main",
        ],
    },
    keywords=[
        "cybersecurity",
        "url-analysis",
        "attack-detection",
        "web-security",
        "network-security",
        "sql-injection",
        "xss",
        "security-tools",
        "penetration-testing",
        "threat-detection",
    ],
    zip_safe=False,
)
