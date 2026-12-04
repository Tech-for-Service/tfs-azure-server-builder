#!/usr/bin/env python3
"""
TFS Azure Server Builder
========================

Interactive CLI to provision hardened Azure VMs for Laravel Forge.

Creates VMs with Trusted Launch, Encryption at Host, NSG rules for Forge,
Managed Identity for blob storage access, and cloud-init that downloads
hardening scripts from GitHub.

Usage:
    python azure-server-builder.py [--dry-run | --version | --help]

The implementation lives in the tfs_builder/ package; this file is the
entry point so existing commands and .bat launchers keep working.
"""

import sys

try:
    import azure.identity  # noqa: F401
    import azure.keyvault.secrets  # noqa: F401
    import azure.mgmt.authorization  # noqa: F401
    import azure.mgmt.compute  # noqa: F401
    import azure.mgmt.keyvault  # noqa: F401
    import azure.mgmt.monitor  # noqa: F401
    import azure.mgmt.network  # noqa: F401
    import azure.mgmt.resource  # noqa: F401
    import azure.mgmt.storage  # noqa: F401
    import azure.mgmt.subscription  # noqa: F401
    import azure.storage.blob  # noqa: F401
    import requests  # noqa: F401
    import rich  # noqa: F401
    import yaml  # noqa: F401
except ImportError as e:
    print(f"\n❌ Missing required package: {e}")
    print("\nInstall requirements with:")
    print("  pip install -r requirements.txt")
    sys.exit(1)

from tfs_builder.cli import main, pause_before_exit

if __name__ == "__main__":
    try:
        main()
    finally:
        pause_before_exit()
