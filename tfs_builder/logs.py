"""Deployment log, execution log and API call tracking."""

import os
import yaml
from azure.storage.blob import BlobServiceClient
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import state
from .constants import HARDENING_REPORTS_CONTAINER
from .storage import ensure_current_user_storage_write_access
from .ui import print_error, prompt


# =============================================================================
# Deployment Logging
# =============================================================================

class DeploymentLog:
    """Captures deployment details for audit trail"""

    def __init__(self):
        self.timestamp = datetime.now(timezone.utc)
        self.sections = []
        self.metadata = {}
        self.selections = {}
        self.resources = {}
        self.security_features = []
        self.errors = []
        self.warnings = []

    def add_metadata(self, key: str, value: str):
        """Add deployment metadata (timestamp, user, subscription, etc.)"""
        self.metadata[key] = value

    def add_selection(self, key: str, value: str, description: str = None):
        """Add user selection (environment, role, etc.)"""
        self.selections[key] = {'value': value, 'description': description}

    def add_resource(self, resource_type: str, name: str, details: Dict[str, Any],
                     api_calls: Optional[List[Dict[str, Any]]] = None):
        """Add created resource with its configuration and optional API calls"""
        if resource_type not in self.resources:
            self.resources[resource_type] = []

        resource_entry = {
            'name': name,
            'details': details
        }

        if api_calls:
            resource_entry['api_calls'] = api_calls

        self.resources[resource_type].append(resource_entry)

    def add_security_feature(self, feature: str):
        """Add enabled security feature"""
        self.security_features.append(feature)

    def add_error(self, message: str):
        """Add error message"""
        self.errors.append(message)

    def add_warning(self, message: str):
        """Add warning message"""
        self.warnings.append(message)

    def generate_report(self) -> str:
        """Generate Markdown formatted deployment report"""
        lines = []

        # Header
        lines.append("# Azure VM Deployment Report")
        lines.append("")
        lines.append(f"**Generated:** {self.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Metadata Section
        lines.append("## Deployment Metadata")
        lines.append("")
        lines.append("| Property | Value |")
        lines.append("|----------|-------|")
        lines.append(f"| **Timestamp (UTC)** | {self.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')} |")
        for key, value in self.metadata.items():
            # Escape pipe characters in values for Markdown table
            safe_value = str(value).replace('|', '\\|')
            lines.append(f"| **{key}** | {safe_value} |")
        lines.append("")

        # Selections Section
        lines.append("## User Selections")
        lines.append("")
        lines.append("| Selection | Value | Description |")
        lines.append("|-----------|-------|-------------|")
        for key, data in self.selections.items():
            value = data['value']
            desc = data.get('description', '')
            # Escape pipe characters
            safe_value = str(value).replace('|', '\\|')
            safe_desc = str(desc).replace('|', '\\|')
            lines.append(f"| **{key}** | {safe_value} | {safe_desc} |")
        lines.append("")

        # Security Features Section
        if self.security_features:
            lines.append("## Security Features Enabled")
            lines.append("")
            for feature in self.security_features:
                lines.append(f"- ✅ {feature}")
            lines.append("")

        # Resources Section
        lines.append("## Resources Created")
        lines.append("")

        for resource_type in sorted(self.resources.keys()):
            resources = self.resources[resource_type]
            lines.append(f"### {resource_type}")
            lines.append("")

            for resource in resources:
                lines.append(f"**Name:** `{resource['name']}`")
                lines.append("")

                # Create a table for resource details
                has_simple_values = any(
                    not isinstance(v, (list, dict))
                    for v in resource['details'].values()
                )

                if has_simple_values:
                    lines.append("| Property | Value |")
                    lines.append("|----------|-------|")

                for detail_key, detail_value in resource['details'].items():
                    if isinstance(detail_value, list):
                        # Handle lists
                        if has_simple_values:
                            lines.append("")  # Close table if open
                            has_simple_values = False
                        lines.append(f"**{detail_key}:**")
                        for item in detail_value:
                            if isinstance(item, dict):
                                for k, v in item.items():
                                    safe_v = str(v).replace('|', '\\|')
                                    lines.append(f"  - **{k}:** {safe_v}")
                            else:
                                lines.append(f"  - {item}")
                        lines.append("")
                    elif isinstance(detail_value, dict):
                        # Handle dicts
                        if has_simple_values:
                            lines.append("")  # Close table if open
                            has_simple_values = False
                        lines.append(f"**{detail_key}:**")
                        for k, v in detail_value.items():
                            safe_v = str(v).replace('|', '\\|')
                            lines.append(f"  - **{k}:** {safe_v}")
                        lines.append("")
                    else:
                        # Simple values go in table
                        safe_value = str(detail_value).replace('|', '\\|')
                        lines.append(f"| **{detail_key}** | {safe_value} |")

                # Add API calls section if present
                if 'api_calls' in resource:
                    lines.append("")
                    lines.append("**API Calls:**")
                    lines.append("")
                    for i, api_call in enumerate(resource['api_calls'], 1):
                        lines.append(f"*Call {i}: `{api_call['method']}`*")
                        lines.append("```yaml")
                        params_yaml = yaml.dump(api_call['parameters'],
                                               default_flow_style=False,
                                               indent=2)
                        lines.append(params_yaml.rstrip())
                        lines.append("```")
                        lines.append("")

                lines.append("")

        # Warnings Section
        if self.warnings:
            lines.append("## ⚠️ Warnings")
            lines.append("")
            for warning in self.warnings:
                lines.append(f"- ⚠️ {warning}")
            lines.append("")

        # Errors Section
        if self.errors:
            lines.append("## ❌ Errors")
            lines.append("")
            for error in self.errors:
                lines.append(f"- ❌ {error}")
            lines.append("")

        # Footer
        lines.append("---")
        lines.append("")
        lines.append("*End of Deployment Report*")

        return "\n".join(lines)

    def save_locally(self, server_name: str, suffix: str = "") -> Optional[str]:
        """Save deployment log to local file

        Args:
            server_name: Server name for filename
            suffix: Optional suffix to add (e.g., "dry-run")
        """
        try:
            # Create logs directory if it doesn't exist
            logs_dir = os.path.join(os.getcwd(), 'logs')
            os.makedirs(logs_dir, exist_ok=True)

            # Generate filename
            timestamp_str = self.timestamp.strftime('%Y%m%d_%H%M%S')
            suffix_part = f"-{suffix}" if suffix else ""
            filename = f"deployment-{server_name}-{timestamp_str}{suffix_part}.md"
            filepath = os.path.join(logs_dir, filename)

            # Write report
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(self.generate_report())

            return filepath
        except Exception as e:
            print_error(f"Failed to save local deployment log: {e}")
            return None

    def upload_to_blob(self, storage_account_name: str, server_name: str,
                       credential, subscription_id: str, storage_account_id: str = None) -> bool:
        """Upload deployment log to Azure Blob Storage"""
        try:
            from azure.storage.blob import BlobServiceClient

            # The signed-in builder user needs Azure Storage data-plane permissions.
            # Owner/Contributor on the storage account is not enough for blob upload
            # when authenticating with Microsoft Entra ID. Verify access here because
            # role assignments can take time to propagate.
            if storage_account_id:
                if not ensure_current_user_storage_write_access(
                    credential, subscription_id, storage_account_id, storage_account_name
                ):
                    return False

            # Build blob service client
            account_url = f"https://{storage_account_name}.blob.core.windows.net"
            blob_service_client = BlobServiceClient(account_url=account_url, credential=credential)

            # Get container client
            container_name = HARDENING_REPORTS_CONTAINER
            container_client = blob_service_client.get_container_client(container_name)

            # Generate blob name: tfs-hardening-reports/{hostname}/deployment-{hostname}-{timestamp}.md
            timestamp_str = self.timestamp.strftime('%Y%m%d_%H%M%S')
            blob_name = f"{server_name}/deployment-{server_name}-{timestamp_str}.md"

            # Upload
            blob_client = container_client.get_blob_client(blob_name)
            report_content = self.generate_report()
            blob_client.upload_blob(report_content, overwrite=True)

            return True
        except Exception as e:
            print_error(f"Failed to upload deployment log to Azure: {e}")
            return False


class ExecutionLog:
    """Captures chronological execution details for debugging and audit"""

    def __init__(self, server_name: str, dry_run: bool = False):
        self.server_name = server_name
        self.dry_run = dry_run
        self.timestamp = datetime.now(timezone.utc)
        self.entries = []  # List of (timestamp, level, message) tuples
        self.api_calls = []  # List of API call details

        # Set up log file path and create initial file
        self.log_file_path = None
        try:
            log_dir = Path("logs")
            log_dir.mkdir(exist_ok=True)

            timestamp_str = self.timestamp.strftime('%Y%m%d_%H%M%S')
            suffix = "-dry-run" if dry_run else ""
            filename = f"execution-{server_name}-{timestamp_str}{suffix}.md"
            self.log_file_path = log_dir / filename

            # Write initial header
            with open(self.log_file_path, 'w', encoding='utf-8') as f:
                f.write(f"# Execution Log: {self.server_name}\n\n")
                if self.dry_run:
                    f.write("**Mode**: DRY-RUN (No resources created)\n")
                else:
                    f.write("**Mode**: LIVE DEPLOYMENT\n")
                f.write(f"**Started**: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n")
                f.write("---\n\n")
        except Exception:
            pass  # Don't let logging setup failures break deployment

    def log(self, level: str, message: str):
        """Add timestamped entry and immediately append to file"""
        try:
            entry_time = datetime.now(timezone.utc)
            self.entries.append((entry_time, level, message))

            # Immediately write to file
            if self.log_file_path:
                self._append_entry_to_file(entry_time, level, message)
        except Exception:
            pass  # Don't let logging failures break deployment

    def _append_entry_to_file(self, entry_time, level: str, message: str):
        """Append a single entry to the log file"""
        try:
            timestamp_str = entry_time.strftime('%H:%M:%S.%f')[:-3]

            with open(self.log_file_path, 'a', encoding='utf-8') as f:
                if level == "API_CALL":
                    f.write(f"### [{timestamp_str}] API Call\n\n")
                    f.write(f"{message}\n\n")
                elif level == "SELECTION":
                    f.write(f"**[{timestamp_str}] User Selection**\n")
                    f.write(f"  {message}\n\n")
                elif level == "PERMISSION":
                    f.write(f"**[{timestamp_str}] Permission Check**\n")
                    f.write(f"  {message}\n\n")
                elif level == "SUCCESS":
                    f.write(f"**[{timestamp_str}] ✓ SUCCESS**\n")
                    f.write(f"  {message}\n\n")
                elif level == "ERROR":
                    f.write(f"**[{timestamp_str}] ✗ ERROR**\n")
                    f.write(f"  {message}\n\n")
                elif level == "WARNING":
                    f.write(f"**[{timestamp_str}] ⚠ WARNING**\n")
                    f.write(f"  {message}\n\n")
                else:  # INFO
                    f.write(f"[{timestamp_str}] {message}\n\n")
        except Exception:
            pass

    def log_selection(self, prompt: str, selection: str):
        """Log user selection"""
        self.log("SELECTION", f"**{prompt}**: {selection}")

    def log_api_call(self, method: str, parameters: Dict[str, Any], dry_run: bool = False):
        """Log Azure SDK API call with full parameters"""
        try:
            prefix = "[DRY-RUN] " if dry_run else ""

            # Format parameters as YAML-like structure
            params_yaml = yaml.dump(parameters, default_flow_style=False, indent=2)

            message = f"{prefix}**API Call**: `{method}`\n```yaml\n{params_yaml}\n```"
            self.log("API_CALL", message)

            self.api_calls.append({
                'timestamp': datetime.now(timezone.utc),
                'method': method,
                'parameters': parameters,
                'dry_run': dry_run
            })
        except Exception:
            pass  # Don't let logging failures break deployment

    def log_permission_check(self, resource_type: str, result: bool):
        """Log permission check result"""
        try:
            status = "✓ GRANTED" if result else "✗ DENIED"
            self.log("PERMISSION", f"{status}: {resource_type}")
        except Exception:
            pass

    def generate_markdown(self) -> str:
        """Generate markdown formatted execution log"""
        lines = []

        # Header
        lines.append(f"# Execution Log: {self.server_name}")
        lines.append("")
        if self.dry_run:
            lines.append("**Mode**: DRY-RUN (No resources created)")
        else:
            lines.append("**Mode**: LIVE DEPLOYMENT")
        lines.append(f"**Started**: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Chronological entries
        for entry_time, level, message in self.entries:
            timestamp_str = entry_time.strftime('%H:%M:%S.%f')[:-3]  # Include milliseconds

            # Level-specific formatting
            if level == "API_CALL":
                lines.append(f"### [{timestamp_str}] API Call")
                lines.append("")
                lines.append(message)
                lines.append("")
            elif level == "SELECTION":
                lines.append(f"**[{timestamp_str}] User Selection**")
                lines.append(f"  {message}")
                lines.append("")
            elif level == "PERMISSION":
                lines.append(f"**[{timestamp_str}] Permission Check**")
                lines.append(f"  {message}")
                lines.append("")
            elif level == "ERROR":
                lines.append(f"**[{timestamp_str}] ❌ ERROR**")
                lines.append(f"  {message}")
                lines.append("")
            elif level == "WARNING":
                lines.append(f"**[{timestamp_str}] ⚠️ WARNING**")
                lines.append(f"  {message}")
                lines.append("")
            elif level == "SUCCESS":
                lines.append(f"**[{timestamp_str}] ✓ SUCCESS**")
                lines.append(f"  {message}")
                lines.append("")
            else:  # INFO
                lines.append(f"[{timestamp_str}] {message}")
                lines.append("")

        # Footer
        end_time = datetime.now(timezone.utc)
        duration = (end_time - self.timestamp).total_seconds()
        lines.append("---")
        lines.append("")
        lines.append(f"**Completed**: {end_time.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append(f"**Duration**: {duration:.2f} seconds")
        lines.append("")
        lines.append(f"**Total Entries**: {len(self.entries)}")
        lines.append(f"**API Calls**: {len(self.api_calls)}")

        return "\n".join(lines)

    def save(self) -> Optional[str]:
        """Finalize execution log by appending summary footer"""
        try:
            # File is already being written in real-time, just append footer
            if self.log_file_path:
                end_time = datetime.now(timezone.utc)
                duration = (end_time - self.timestamp).total_seconds()

                with open(self.log_file_path, 'a', encoding='utf-8') as f:
                    f.write("---\n\n")
                    f.write(f"**Completed**: {end_time.strftime('%Y-%m-%d %H:%M:%S UTC')}\n")
                    f.write(f"**Duration**: {duration:.2f} seconds\n\n")
                    f.write(f"**Total Entries**: {len(self.entries)}\n")
                    f.write(f"**API Calls**: {len(self.api_calls)}\n")

                return str(self.log_file_path)
            return None
        except Exception as e:
            print_error(f"Failed to finalize execution log: {e}")
            return None


class ApiCallTracker:
    """Context manager to track Azure SDK API calls"""

    def __init__(self, exec_log: Optional['ExecutionLog'],
                 deploy_log: Optional['DeploymentLog'],
                 method_name: str):
        self.exec_log = exec_log
        self.deploy_log = deploy_log
        self.method_name = method_name
        self.parameters = {}
        self.api_calls = []

    def __enter__(self):
        return self

    def track_call(self, sdk_method: str, params: Dict[str, Any]):
        """Record an API call with its parameters"""
        try:
            # Sanitize sensitive data
            safe_params = self._sanitize_params(params)

            call_record = {
                'method': sdk_method,
                'parameters': safe_params
            }

            self.api_calls.append(call_record)

            # Log to execution log
            if self.exec_log:
                self.exec_log.log_api_call(sdk_method, safe_params, state.DRY_RUN)
        except Exception:
            pass  # Don't let logging failures break deployment

    def _sanitize_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Remove sensitive data from parameters"""
        try:
            sanitized = {}
            for key, value in params.items():
                if key in ['credential', 'password', 'secret', 'key_data', 'ssh_public_key']:
                    sanitized[key] = '***REDACTED***'
                elif isinstance(value, dict):
                    sanitized[key] = self._sanitize_params(value)
                elif isinstance(value, list):
                    sanitized[key] = [self._sanitize_params(item) if isinstance(item, dict) else item
                                     for item in value]
                else:
                    sanitized[key] = str(value) if value is not None else None
            return sanitized
        except Exception:
            return {'error': 'Failed to sanitize parameters'}

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False

    def get_api_calls(self) -> List[Dict[str, Any]]:
        """Return collected API calls"""
        return self.api_calls
