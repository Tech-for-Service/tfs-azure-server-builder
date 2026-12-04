"""TFS Azure Server Builder package.

Modules:
    constants    Version, script checksums, paths, shared constants
    state        Runtime flags (DRY_RUN)
    models       Dataclasses passed between phases
    utils        Retry decorator, validation, semver helpers
    ui           Terminal output and prompt primitives
    config       settings.yaml / data/*.json loading and validation
    logs         Deployment log, execution log, API call tracking
    azure_setup  Auth, subscription, permissions, providers, features, server IDs
    keys         SSH key generation and Key Vault backup
    storage      Shared reports storage account and role assignments
    cloud_init   config.env and cloud-init generation
    resources    Azure resource creation (RG, network, NSG, VM, alerts)
    prompts      Interactive server configuration
    cli          Entry point (main)
"""

import logging

# Suppress verbose Azure SDK logging
logging.getLogger('azure').setLevel(logging.ERROR)
logging.getLogger('azure.identity').setLevel(logging.ERROR)
logging.getLogger('msal').setLevel(logging.ERROR)
