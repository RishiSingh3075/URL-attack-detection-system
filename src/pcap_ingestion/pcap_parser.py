"""
PCAP Parser Module

This module provides functionality for parsing PCAP files and extracting
HTTP traffic for analysis.

Classes:
    PcapParser: Main PCAP parsing engine
    NetworkPacket: Representation of a network packet
    HTTPTransaction: HTTP request/response pair
    HTTPExtractor: HTTP traffic extraction utilities
"""

import logging
import time
from datetime import datetime
from typing import List, Dict, Optional, Tuple, Iterator
from dataclasses import dataclass
import struct
import socket

try:
    import pyshark
    PYSHARK_AVAILABLE = True
except ImportError:
    PYSHARK_AVAILABLE = False

try:
    from scapy.all import rdpcap, IP, TCP
    from scapy.layers.http import HTTPRequest, HTTPResponse
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


@dataclass
class NetworkPacket:
    """
    Representation of a network packet.
    
    Attributes:
        timestamp: Packet timestamp
        source_ip: Source IP address
        dest_ip: Destination IP address
        source_port: Source port
        dest_port: Destination port
        protocol: Protocol (TCP, UDP, etc.)
        length: Packet length
        payload: Packet payload data
    """
    timestamp: float
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: str
    length: int
    payload: bytes = b""


@dataclass
class HTTPTransaction:
    """
    HTTP request/response transaction.
    
    Attributes:
        request_timestamp: When the request was made
        response_timestamp: When the response was received
        source_ip: Client IP address
        dest_ip: Server IP address
        method: HTTP method (GET, POST, etc.)
        url: Request URL
        headers: HTTP headers
        body: Request/response body
        status_code: HTTP response status code
        user_agent: User agent string
        referer: Referer header
        content_type: Content type
    """
    request_timestamp: float
    response_timestamp: Optional[float] = None
    source_ip: str = ""
    dest_ip: str = ""
    method: str = ""
    url: str = ""
    headers: Dict[str, str] = None
    body: str = ""
    status_code: Optional[int] = None
    user_agent: str = ""
    referer: str = ""
    content_type: str = ""
    
    def __post_init__(self):
        if self.headers is None:
            self.headers = {}


class HTTPExtractor:
    """
    Utility class for extracting HTTP traffic from network packets.
    """
    
    def __init__(self):
        """Initialize the HTTP extractor."""
        self.logger = logging.getLogger(__name__)
        self.http_ports = {80, 443, 8080, 8443, 8000, 3000}
    
    def extract_http_from_payload(self, payload: bytes) -> Optional[HTTPTransaction]:
        """
        Extract HTTP transaction from packet payload.
        
        Args:
            payload: Raw packet payload
            
        Returns:
            HTTPTransaction object if HTTP traffic found, None otherwise
        """
        try:
            # Try to decode as HTTP
            payload_str = payload.decode('utf-8', errors='ignore')
            
            # Check if this looks like HTTP
            if not self._is_http_traffic(payload_str):
                return None
            
            # Parse HTTP request/response
            return self._parse_http_content(payload_str)
            
        except Exception as e:
            self.logger.debug(f"Error extracting HTTP from payload: {e}")
            return None
    
    def _is_http_traffic(self, content: str) -> bool:
        """Check if content appears to be HTTP traffic."""
        http_methods = ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'PATCH']
        http_responses = ['HTTP/1.0', 'HTTP/1.1', 'HTTP/2']
        
        # Check for HTTP request
        first_line = content.split('\n')[0] if content else ""
        if any(first_line.startswith(method) for method in http_methods):
            return True
        
        # Check for HTTP response
        if any(first_line.startswith(response) for response in http_responses):
            return True
        
        return False
    
    def _parse_http_content(self, content: str) -> Optional[HTTPTransaction]:
        """Parse HTTP content into transaction object."""
        lines = content.split('\n')
        if not lines:
            return None
        
        # Parse first line
        first_line = lines[0].strip()
        
        # Determine if request or response
        if any(first_line.startswith(method) for method in ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS']):
            return self._parse_http_request(lines)
        elif first_line.startswith('HTTP/'):
            return self._parse_http_response(lines)
        
        return None
    
    def _parse_http_request(self, lines: List[str]) -> HTTPTransaction:
        """Parse HTTP request lines."""
        transaction = HTTPTransaction(request_timestamp=time.time())
        
        # Parse request line
        if lines:
            parts = lines[0].strip().split(' ')
            if len(parts) >= 3:
                transaction.method = parts[0]
                transaction.url = parts[1]
        
        # Parse headers
        headers = {}
        body_start = len(lines)
        
        for i, line in enumerate(lines[1:], 1):
            if line.strip() == "":
                body_start = i + 1
                break
            
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip().lower()] = value.strip()
        
        transaction.headers = headers
        transaction.user_agent = headers.get('user-agent', '')
        transaction.referer = headers.get('referer', '')
        transaction.content_type = headers.get('content-type', '')
        
        # Parse body
        if body_start < len(lines):
            transaction.body = '\n'.join(lines[body_start:])
        
        return transaction
    
    def _parse_http_response(self, lines: List[str]) -> HTTPTransaction:
        """Parse HTTP response lines."""
        transaction = HTTPTransaction(request_timestamp=time.time())
        
        # Parse status line
        if lines:
            parts = lines[0].strip().split(' ')
            if len(parts) >= 2:
                try:
                    transaction.status_code = int(parts[1])
                except ValueError:
                    pass
        
        # Parse headers (similar to request parsing)
        headers = {}
        body_start = len(lines)
        
        for i, line in enumerate(lines[1:], 1):
            if line.strip() == "":
                body_start = i + 1
                break
            
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip().lower()] = value.strip()
        
        transaction.headers = headers
        transaction.content_type = headers.get('content-type', '')
        
        # Parse body
        if body_start < len(lines):
            transaction.body = '\n'.join(lines[body_start:])
        
        return transaction


class PcapParser:
    """
    Main PCAP parsing engine.
    
    This class provides functionality to parse PCAP files and extract
    HTTP traffic for analysis.
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the PCAP parser.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Parser settings
        self.extract_http_only = self.config.get('extract_http_only', True)
        self.max_packets = self.config.get('max_packets', 10000)
        self.timeout_seconds = self.config.get('timeout_seconds', 300)
        
        # Initialize extractors
        self.http_extractor = HTTPExtractor()
        
        # Check available libraries
        self.parser_backend = self._select_parser_backend()
    
    def parse_file(self, pcap_file: str) -> List[HTTPTransaction]:
        """
        Parse a PCAP file and extract HTTP transactions.
        
        Args:
            pcap_file: Path to PCAP file
            
        Returns:
            List of HTTPTransaction objects
        """
        self.logger.info(f"Parsing PCAP file: {pcap_file}")
        
        if self.parser_backend == 'pyshark':
            return self._parse_with_pyshark(pcap_file)
        elif self.parser_backend == 'scapy':
            return self._parse_with_scapy(pcap_file)
        else:
            return self._parse_with_builtin(pcap_file)
    
    def _select_parser_backend(self) -> str:
        """Select the best available parser backend."""
        preferred_backend = self.config.get('parser_backend', 'auto')
        
        if preferred_backend == 'pyshark' and PYSHARK_AVAILABLE:
            return 'pyshark'
        elif preferred_backend == 'scapy' and SCAPY_AVAILABLE:
            return 'scapy'
        elif preferred_backend == 'auto':
            if PYSHARK_AVAILABLE:
                return 'pyshark'
            elif SCAPY_AVAILABLE:
                return 'scapy'
            else:
                return 'builtin'
        else:
            return 'builtin'
    
    def _parse_with_pyshark(self, pcap_file: str) -> List[HTTPTransaction]:
        """Parse PCAP file using PyShark."""
        transactions = []
        
        try:
            cap = pyshark.FileCapture(pcap_file)
            
            packet_count = 0
            for packet in cap:
                if packet_count >= self.max_packets:
                    break
                
                try:
                    # Check if packet has HTTP layer
                    if hasattr(packet, 'http'):
                        transaction = self._extract_http_from_pyshark_packet(packet)
                        if transaction:
                            transactions.append(transaction)
                    
                    packet_count += 1
                    
                except Exception as e:
                    self.logger.debug(f"Error processing packet {packet_count}: {e}")
                    continue
            
            cap.close()
            
        except Exception as e:
            self.logger.error(f"Error parsing PCAP with PyShark: {e}")
        
        self.logger.info(f"Extracted {len(transactions)} HTTP transactions")
        return transactions
    
    def _parse_with_scapy(self, pcap_file: str) -> List[HTTPTransaction]:
        """Parse PCAP file using Scapy."""
        transactions = []
        
        try:
            packets = rdpcap(pcap_file)
            
            for i, packet in enumerate(packets[:self.max_packets]):
                try:
                    # Check if packet has HTTP layer
                    if packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse):
                        transaction = self._extract_http_from_scapy_packet(packet)
                        if transaction:
                            transactions.append(transaction)
                
                except Exception as e:
                    self.logger.debug(f"Error processing packet {i}: {e}")
                    continue
            
        except Exception as e:
            self.logger.error(f"Error parsing PCAP with Scapy: {e}")
        
        self.logger.info(f"Extracted {len(transactions)} HTTP transactions")
        return transactions
    
    def _parse_with_builtin(self, pcap_file: str) -> List[HTTPTransaction]:
        """Parse PCAP file using built-in parser (basic functionality)."""
        transactions = []
        
        try:
            with open(pcap_file, 'rb') as f:
                # Simple PCAP parsing (very basic implementation)
                # This is a fallback when no other libraries are available
                
                # Read PCAP global header
                global_header = f.read(24)
                if len(global_header) < 24:
                    self.logger.error("Invalid PCAP file: too short")
                    return transactions
                
                # Parse packet records
                packet_count = 0
                while packet_count < self.max_packets:
                    # Read packet header
                    packet_header = f.read(16)
                    if len(packet_header) < 16:
                        break  # End of file
                    
                    # Parse packet header
                    ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', packet_header)
                    
                    # Read packet data
                    packet_data = f.read(incl_len)
                    if len(packet_data) < incl_len:
                        break
                    
                    # Try to extract HTTP from packet data
                    transaction = self._extract_http_from_raw_packet(packet_data, ts_sec + ts_usec / 1000000)
                    if transaction:
                        transactions.append(transaction)
                    
                    packet_count += 1
        
        except Exception as e:
            self.logger.error(f"Error parsing PCAP with built-in parser: {e}")
        
        self.logger.info(f"Extracted {len(transactions)} HTTP transactions")
        return transactions
    
    def _extract_http_from_pyshark_packet(self, packet) -> Optional[HTTPTransaction]:
        """Extract HTTP transaction from PyShark packet."""
        try:
            transaction = HTTPTransaction(
                request_timestamp=float(packet.sniff_timestamp),
                source_ip=packet.ip.src,
                dest_ip=packet.ip.dst
            )
            
            if hasattr(packet.http, 'request_method'):
                # HTTP Request
                transaction.method = packet.http.request_method
                transaction.url = getattr(packet.http, 'request_uri', '')
                
                # Extract headers
                for field_name in packet.http.field_names:
                    if field_name.startswith('http.'):
                        header_name = field_name.replace('http.', '').replace('_', '-')
                        header_value = getattr(packet.http, field_name.replace('http.', ''))
                        transaction.headers[header_name] = str(header_value)
            
            elif hasattr(packet.http, 'response_code'):
                # HTTP Response
                transaction.status_code = int(packet.http.response_code)
            
            return transaction
            
        except Exception as e:
            self.logger.debug(f"Error extracting HTTP from PyShark packet: {e}")
            return None
    
    def _extract_http_from_scapy_packet(self, packet) -> Optional[HTTPTransaction]:
        """Extract HTTP transaction from Scapy packet."""
        try:
            transaction = HTTPTransaction(
                request_timestamp=packet.time,
                source_ip=packet[IP].src,
                dest_ip=packet[IP].dst
            )
            
            if packet.haslayer(HTTPRequest):
                # HTTP Request
                http_layer = packet[HTTPRequest]
                transaction.method = http_layer.Method.decode() if http_layer.Method else ""
                transaction.url = http_layer.Path.decode() if http_layer.Path else ""
                
                # Extract headers from raw data
                if hasattr(http_layer, 'fields'):
                    for field, value in http_layer.fields.items():
                        if isinstance(value, bytes):
                            transaction.headers[field] = value.decode('utf-8', errors='ignore')
                        else:
                            transaction.headers[field] = str(value)
            
            elif packet.haslayer(HTTPResponse):
                # HTTP Response
                http_layer = packet[HTTPResponse]
                if hasattr(http_layer, 'Status_Code'):
                    transaction.status_code = int(http_layer.Status_Code)
            
            return transaction
            
        except Exception as e:
            self.logger.debug(f"Error extracting HTTP from Scapy packet: {e}")
            return None
    
    def _extract_http_from_raw_packet(self, packet_data: bytes, timestamp: float) -> Optional[HTTPTransaction]:
        """Extract HTTP transaction from raw packet data."""
        try:
            # Basic Ethernet + IP + TCP parsing
            if len(packet_data) < 54:  # Minimum Ethernet + IP + TCP header size
                return None
            
            # Skip Ethernet header (14 bytes)
            ip_data = packet_data[14:]
            
            # Parse IP header
            if len(ip_data) < 20:
                return None
            
            ip_version = (ip_data[0] >> 4) & 0xF
            if ip_version != 4:
                return None  # Only support IPv4 for now
            
            ip_header_length = (ip_data[0] & 0xF) * 4
            protocol = ip_data[9]
            
            if protocol != 6:  # Not TCP
                return None
            
            source_ip = socket.inet_ntoa(ip_data[12:16])
            dest_ip = socket.inet_ntoa(ip_data[16:20])
            
            # Parse TCP header
            tcp_data = ip_data[ip_header_length:]
            if len(tcp_data) < 20:
                return None
            
            source_port = struct.unpack('>H', tcp_data[0:2])[0]
            dest_port = struct.unpack('>H', tcp_data[2:4])[0]
            tcp_header_length = ((tcp_data[12] >> 4) & 0xF) * 4
            
            # Extract HTTP payload
            http_payload = tcp_data[tcp_header_length:]
            
            if http_payload:
                transaction = self.http_extractor.extract_http_from_payload(http_payload)
                if transaction:
                    transaction.request_timestamp = timestamp
                    transaction.source_ip = source_ip
                    transaction.dest_ip = dest_ip
                    return transaction
            
        except Exception as e:
            self.logger.debug(f"Error extracting HTTP from raw packet: {e}")
        
        return None
    
    def get_stats(self) -> Dict[str, any]:
        """Get parser statistics."""
        return {
            'parser_backend': self.parser_backend,
            'extract_http_only': self.extract_http_only,
            'max_packets': self.max_packets,
            'timeout_seconds': self.timeout_seconds,
            'pyshark_available': PYSHARK_AVAILABLE,
            'scapy_available': SCAPY_AVAILABLE,
        }


def main():
    """
    Main function for running PCAP parser as a standalone script.
    """
    import sys
    
    if len(sys.argv) != 2:
        print("Usage: python pcap_parser.py <pcap_file>")
        sys.exit(1)
    
    pcap_file = sys.argv[1]
    parser = PcapParser()
    transactions = parser.parse_file(pcap_file)
    
    print(f"Parsed {len(transactions)} HTTP transactions from {pcap_file}")
    
    for i, transaction in enumerate(transactions[:5]):  # Show first 5
        print(f"\nTransaction {i+1}:")
        print(f"  Method: {transaction.method}")
        print(f"  URL: {transaction.url}")
        print(f"  Source: {transaction.source_ip}")
        print(f"  Destination: {transaction.dest_ip}")
        print(f"  Status Code: {transaction.status_code}")


if __name__ == "__main__":
    main()
