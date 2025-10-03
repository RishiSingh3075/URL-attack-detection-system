"""
Security Logger Module

This module provides comprehensive logging functionality specifically
designed for cybersecurity applications.

Features:
- Multiple log levels and handlers
- Security event logging
- Audit trail functionality
- Log rotation and retention
- Structured logging for analysis
- Alert integration

Classes:
    SecurityLogger: Main security logging class
    AuditLogger: Specialized audit logging
    LogAnalyzer: Log analysis utilities
"""

import logging
import logging.handlers
import os
import json
import time
from datetime import datetime
from typing import Dict, Any, Optional, List
from pathlib import Path
from enum import Enum


class LogLevel(Enum):
    """Security-specific log levels."""
    TRACE = 5
    DEBUG = 10
    INFO = 20
    WARNING = 30
    ERROR = 40
    CRITICAL = 50
    SECURITY = 60  # Custom level for security events


class SecurityEventType(Enum):
    """Types of security events."""
    ATTACK_DETECTED = "attack_detected"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    ACCESS_DENIED = "access_denied"
    AUTHENTICATION_FAILURE = "authentication_failure"
    CONFIGURATION_CHANGE = "configuration_change"
    DATA_EXPORT = "data_export"
    SYSTEM_ERROR = "system_error"
    PERFORMANCE_ISSUE = "performance_issue"


class SecurityFormatter(logging.Formatter):
    """
    Custom formatter for security logs with structured output.
    """
    
    def __init__(self, include_metadata=True):
        """Initialize the security formatter."""
        self.include_metadata = include_metadata
        super().__init__()
    
    def format(self, record):
        """Format log record with security-specific information."""
        # Base log entry
        log_entry = {
            'timestamp': datetime.fromtimestamp(record.created).isoformat(),
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
        }
        
        # Add security-specific metadata
        if self.include_metadata:
            log_entry.update({
                'thread_id': record.thread,
                'process_id': record.process,
                'module': record.module,
                'function': record.funcName,
                'line_number': record.lineno,
            })
        
        # Add custom fields if present
        if hasattr(record, 'security_event_type'):
            log_entry['security_event_type'] = record.security_event_type
        
        if hasattr(record, 'source_ip'):
            log_entry['source_ip'] = record.source_ip
        
        if hasattr(record, 'target_url'):
            log_entry['target_url'] = record.target_url
        
        if hasattr(record, 'attack_type'):
            log_entry['attack_type'] = record.attack_type
        
        if hasattr(record, 'severity'):
            log_entry['severity'] = record.severity
        
        if hasattr(record, 'metadata'):
            log_entry['metadata'] = record.metadata
        
        return json.dumps(log_entry, default=str)


class SecurityLogger:
    """
    Main security logging class with advanced features for cybersecurity applications.
    """
    
    def __init__(self, name: str = "SecurityLogger", config: Optional[Dict] = None):
        """
        Initialize the security logger.
        
        Args:
            name: Logger name
            config: Configuration dictionary
        """
        self.config = config or {}
        self.name = name
        
        # Create logger
        self.logger = logging.getLogger(name)
        self.logger.setLevel(self._get_log_level())
        
        # Clear existing handlers
        self.logger.handlers.clear()
        
        # Setup handlers
        self._setup_handlers()
        
        # Add custom security level
        logging.addLevelName(LogLevel.SECURITY.value, "SECURITY")
        logging.addLevelName(LogLevel.TRACE.value, "TRACE")
        
        # Statistics tracking
        self.stats = {
            'total_events': 0,
            'events_by_level': {},
            'events_by_type': {},
            'start_time': time.time(),
        }
    
    def _get_log_level(self) -> int:
        """Get configured log level."""
        level_name = self.config.get('level', 'INFO').upper()
        return getattr(LogLevel, level_name, LogLevel.INFO).value
    
    def _setup_handlers(self):
        """Setup log handlers based on configuration."""
        # Console handler
        if self.config.get('console_logging', {}).get('enabled', True):
            console_handler = logging.StreamHandler()
            console_handler.setLevel(self._get_log_level())
            
            if self.config.get('console_logging', {}).get('structured', False):
                console_handler.setFormatter(SecurityFormatter())
            else:
                formatter = logging.Formatter(
                    self.config.get('format', '%(asctime)s - %(name)s - %(levelname)s - %(message)s'),
                    datefmt=self.config.get('date_format', '%Y-%m-%d %H:%M:%S')
                )
                console_handler.setFormatter(formatter)
            
            self.logger.addHandler(console_handler)
        
        # File handler
        file_config = self.config.get('file_logging', {})
        if file_config.get('enabled', True):
            log_file = file_config.get('log_file', 'logs/security.log')
            
            # Create log directory if it doesn't exist
            log_dir = os.path.dirname(log_file)
            if log_dir:
                os.makedirs(log_dir, exist_ok=True)
            
            # Setup rotating file handler
            max_bytes = file_config.get('max_file_size_mb', 50) * 1024 * 1024
            backup_count = file_config.get('backup_count', 5)
            
            file_handler = logging.handlers.RotatingFileHandler(
                log_file, maxBytes=max_bytes, backupCount=backup_count
            )
            file_handler.setLevel(self._get_log_level())
            file_handler.setFormatter(SecurityFormatter())
            
            self.logger.addHandler(file_handler)
        
        # Syslog handler
        syslog_config = self.config.get('syslog', {})
        if syslog_config.get('enabled', False):
            try:
                syslog_handler = logging.handlers.SysLogHandler(
                    address=(
                        syslog_config.get('server', 'localhost'),
                        syslog_config.get('port', 514)
                    ),
                    facility=getattr(
                        logging.handlers.SysLogHandler,
                        syslog_config.get('facility', 'LOG_LOCAL0')
                    )
                )
                syslog_handler.setLevel(self._get_log_level())
                syslog_handler.setFormatter(SecurityFormatter(include_metadata=False))
                
                self.logger.addHandler(syslog_handler)
            except Exception as e:
                self.logger.error(f"Failed to setup syslog handler: {e}")
    
    def security(self, message: str, event_type: SecurityEventType = None, **kwargs):
        """
        Log a security event.
        
        Args:
            message: Log message
            event_type: Type of security event
            **kwargs: Additional security context
        """
        self._log_with_context(LogLevel.SECURITY.value, message, event_type, **kwargs)
    
    def attack_detected(self, attack_type: str, source_ip: str = None, 
                       target_url: str = None, severity: str = "medium", **kwargs):
        """
        Log an attack detection event.
        
        Args:
            attack_type: Type of attack detected
            source_ip: Source IP address
            target_url: Target URL
            severity: Attack severity
            **kwargs: Additional context
        """
        message = f"Attack detected: {attack_type}"
        if source_ip:
            message += f" from {source_ip}"
        if target_url:
            message += f" targeting {target_url}"
        
        self._log_with_context(
            LogLevel.SECURITY.value, message,
            SecurityEventType.ATTACK_DETECTED,
            attack_type=attack_type,
            source_ip=source_ip,
            target_url=target_url,
            severity=severity,
            **kwargs
        )
    
    def suspicious_activity(self, description: str, source_ip: str = None, **kwargs):
        """
        Log suspicious activity.
        
        Args:
            description: Description of suspicious activity
            source_ip: Source IP address
            **kwargs: Additional context
        """
        self._log_with_context(
            LogLevel.WARNING.value, f"Suspicious activity: {description}",
            SecurityEventType.SUSPICIOUS_ACTIVITY,
            source_ip=source_ip,
            **kwargs
        )
    
    def access_denied(self, resource: str, user: str = None, source_ip: str = None, **kwargs):
        """
        Log access denied event.
        
        Args:
            resource: Resource that was denied access
            user: Username (if applicable)
            source_ip: Source IP address
            **kwargs: Additional context
        """
        message = f"Access denied to resource: {resource}"
        if user:
            message += f" for user: {user}"
        if source_ip:
            message += f" from IP: {source_ip}"
        
        self._log_with_context(
            LogLevel.WARNING.value, message,
            SecurityEventType.ACCESS_DENIED,
            resource=resource,
            user=user,
            source_ip=source_ip,
            **kwargs
        )
    
    def authentication_failure(self, username: str = None, source_ip: str = None, **kwargs):
        """
        Log authentication failure.
        
        Args:
            username: Failed username
            source_ip: Source IP address
            **kwargs: Additional context
        """
        message = "Authentication failure"
        if username:
            message += f" for username: {username}"
        if source_ip:
            message += f" from IP: {source_ip}"
        
        self._log_with_context(
            LogLevel.WARNING.value, message,
            SecurityEventType.AUTHENTICATION_FAILURE,
            username=username,
            source_ip=source_ip,
            **kwargs
        )
    
    def data_export(self, export_type: str, record_count: int = None, 
                   user: str = None, **kwargs):
        """
        Log data export event.
        
        Args:
            export_type: Type of data being exported
            record_count: Number of records exported
            user: User performing the export
            **kwargs: Additional context
        """
        message = f"Data export: {export_type}"
        if record_count is not None:
            message += f" ({record_count} records)"
        if user:
            message += f" by user: {user}"
        
        self._log_with_context(
            LogLevel.INFO.value, message,
            SecurityEventType.DATA_EXPORT,
            export_type=export_type,
            record_count=record_count,
            user=user,
            **kwargs
        )
    
    def _log_with_context(self, level: int, message: str, 
                         event_type: SecurityEventType = None, **kwargs):
        """
        Log message with security context.
        
        Args:
            level: Log level
            message: Log message
            event_type: Security event type
            **kwargs: Additional context
        """
        # Update statistics
        self.stats['total_events'] += 1
        level_name = logging.getLevelName(level)
        self.stats['events_by_level'][level_name] = self.stats['events_by_level'].get(level_name, 0) + 1
        
        if event_type:
            self.stats['events_by_type'][event_type.value] = self.stats['events_by_type'].get(event_type.value, 0) + 1
        
        # Create log record with extra fields
        extra = {}
        if event_type:
            extra['security_event_type'] = event_type.value
        
        # Add all kwargs as extra fields
        extra.update(kwargs)
        
        # Log the message
        self.logger.log(level, message, extra=extra)
    
    def debug(self, message: str, **kwargs):
        """Log debug message."""
        self._log_with_context(LogLevel.DEBUG.value, message, **kwargs)
    
    def info(self, message: str, **kwargs):
        """Log info message."""
        self._log_with_context(LogLevel.INFO.value, message, **kwargs)
    
    def warning(self, message: str, **kwargs):
        """Log warning message."""
        self._log_with_context(LogLevel.WARNING.value, message, **kwargs)
    
    def error(self, message: str, **kwargs):
        """Log error message."""
        self._log_with_context(LogLevel.ERROR.value, message, **kwargs)
    
    def critical(self, message: str, **kwargs):
        """Log critical message."""
        self._log_with_context(LogLevel.CRITICAL.value, message, **kwargs)
    
    def get_stats(self) -> Dict[str, Any]:
        """Get logging statistics."""
        runtime = time.time() - self.stats['start_time']
        return {
            **self.stats,
            'runtime_seconds': runtime,
            'events_per_second': self.stats['total_events'] / runtime if runtime > 0 else 0,
        }
    
    def reset_stats(self):
        """Reset logging statistics."""
        self.stats = {
            'total_events': 0,
            'events_by_level': {},
            'events_by_type': {},
            'start_time': time.time(),
        }


class AuditLogger:
    """
    Specialized audit logger for compliance and forensic purposes.
    """
    
    def __init__(self, audit_file: str = "logs/audit.log", config: Optional[Dict] = None):
        """
        Initialize the audit logger.
        
        Args:
            audit_file: Path to audit log file
            config: Configuration dictionary
        """
        self.config = config or {}
        self.audit_file = audit_file
        
        # Create audit directory
        audit_dir = os.path.dirname(audit_file)
        if audit_dir:
            os.makedirs(audit_dir, exist_ok=True)
        
        # Setup audit logger
        self.logger = logging.getLogger("AuditLogger")
        self.logger.setLevel(logging.INFO)
        
        # File handler with no rotation (for audit integrity)
        handler = logging.FileHandler(audit_file, mode='a')
        handler.setFormatter(SecurityFormatter(include_metadata=True))
        
        self.logger.addHandler(handler)
    
    def log_user_action(self, user: str, action: str, resource: str = None, 
                       result: str = "success", **kwargs):
        """
        Log user action for audit trail.
        
        Args:
            user: Username
            action: Action performed
            resource: Resource affected
            result: Result of action
            **kwargs: Additional context
        """
        message = f"User action: {user} performed {action}"
        if resource:
            message += f" on {resource}"
        message += f" - Result: {result}"
        
        extra = {
            'audit_type': 'user_action',
            'user': user,
            'action': action,
            'resource': resource,
            'result': result,
            **kwargs
        }
        
        self.logger.info(message, extra=extra)
    
    def log_system_event(self, event_type: str, description: str, **kwargs):
        """
        Log system event for audit trail.
        
        Args:
            event_type: Type of system event
            description: Event description
            **kwargs: Additional context
        """
        extra = {
            'audit_type': 'system_event',
            'event_type': event_type,
            **kwargs
        }
        
        self.logger.info(f"System event: {event_type} - {description}", extra=extra)
    
    def log_configuration_change(self, component: str, old_value: str = None, 
                                new_value: str = None, user: str = None, **kwargs):
        """
        Log configuration change for audit trail.
        
        Args:
            component: Component that was changed
            old_value: Previous value
            new_value: New value
            user: User who made the change
            **kwargs: Additional context
        """
        message = f"Configuration change: {component}"
        if old_value and new_value:
            message += f" changed from '{old_value}' to '{new_value}'"
        if user:
            message += f" by user: {user}"
        
        extra = {
            'audit_type': 'configuration_change',
            'component': component,
            'old_value': old_value,
            'new_value': new_value,
            'user': user,
            **kwargs
        }
        
        self.logger.info(message, extra=extra)


def create_security_logger(name: str = "SecurityLogger", 
                          config_file: str = None) -> SecurityLogger:
    """
    Factory function to create a security logger with optional config file.
    
    Args:
        name: Logger name
        config_file: Path to configuration file
        
    Returns:
        SecurityLogger instance
    """
    config = {}
    
    if config_file and os.path.exists(config_file):
        try:
            import yaml
            with open(config_file, 'r') as f:
                config = yaml.safe_load(f).get('logging', {})
        except Exception as e:
            print(f"Warning: Could not load logging config from {config_file}: {e}")
    
    return SecurityLogger(name, config)


def main():
    """
    Main function for testing the security logger.
    """
    # Create security logger
    logger = SecurityLogger("TestLogger")
    
    # Test various log types
    logger.info("Security logger initialized")
    logger.attack_detected("SQL Injection", source_ip="192.168.1.100", target_url="http://example.com/login")
    logger.suspicious_activity("Multiple failed login attempts", source_ip="10.0.0.50")
    logger.access_denied("/admin", user="guest", source_ip="172.16.0.10")
    logger.authentication_failure(username="admin", source_ip="203.0.113.5")
    logger.data_export("attack_results", record_count=150, user="analyst")
    
    # Print statistics
    stats = logger.get_stats()
    print(f"\nLogger Statistics:")
    print(f"Total events: {stats['total_events']}")
    print(f"Events by level: {stats['events_by_level']}")
    print(f"Events by type: {stats['events_by_type']}")
    print(f"Runtime: {stats['runtime_seconds']:.2f} seconds")


if __name__ == "__main__":
    main()
