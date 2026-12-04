"""Command-line entry point."""

import os
import sys
from datetime import datetime, timezone

from . import state
from .azure_setup import scan_existing_servers, setup_azure_environment
from .config import load_config
from .constants import Colors, VERSION
from .logs import DeploymentLog, ExecutionLog
from .prompts import collect_server_configuration, display_deployment_summary, review_and_confirm_deployment
from .resources import deploy_azure_resources
from .storage import save_deployment_artifacts
from .updater import run_update_scripts
from .ui import enable_windows_ansi, print_error, print_header, print_info, print_subheader, print_success, print_warning


def pause_before_exit():
    """Keep the console window open at the end of execution.

    This is helpful when the script is launched by double-clicking or from a
    terminal that closes automatically after the process exits. Set the
    environment variable TFS_NO_EXIT_PAUSE=1 to skip this pause.
    """
    if os.environ.get("TFS_NO_EXIT_PAUSE", "").lower() in ("1", "true", "yes"):
        return

    try:
        print()
        input("Press Enter to close this window...")
    except (EOFError, KeyboardInterrupt):
        pass


def main():
    """Main script entry point - orchestrates VM deployment workflow"""

    # Handle command-line arguments
    args = [a.lower() for a in sys.argv[1:]]
    known = {'--version', '-v', '--dry-run', '--help', '-h', '--update-scripts'}
    unknown = [a for a in args if a not in known]
    if unknown:
        print_error(f"Unknown argument: {unknown[0]}")
        print_info("Use --help to see available options")
        sys.exit(1)

    if '--version' in args or '-v' in args:
        print(f"TFS Azure Server Builder v{VERSION}")
        print(f"Python: {sys.version.split()[0]}")
        sys.exit(0)

    if '--help' in args or '-h' in args:
        print("TFS Azure Server Builder")
        print("\nUsage:")
        print("  python azure-server-builder.py                  # Interactive deployment")
        print("  python azure-server-builder.py --dry-run        # Preview without deploying")
        print("  python azure-server-builder.py --update-scripts # Push current scripts to existing servers")
        print("  python azure-server-builder.py --update-scripts --dry-run  # Show the update script only")
        print("  python azure-server-builder.py --version        # Show version info")
        print("  python azure-server-builder.py --help           # Show this help")
        print("\nSet TFS_NO_EXIT_PAUSE=1 to skip the final pause.")
        sys.exit(0)

    if '--dry-run' in args:
        state.DRY_RUN = True
        print(f"{Colors.CYAN}[DRY RUN] No resources will be created or changed{Colors.NC}\n")

    # Terminal setup
    enable_windows_ansi()
    print_header("Azure Server Builder")
    print("Interactive VM provisioning with infrastructure standards\n")

    # Load and validate configuration
    config = load_config()
    print_success(f"Loaded configuration (InfraStandard {config['defaults']['infra_standard_version']})")

    if '--update-scripts' in args:
        sys.exit(run_update_scripts(config))

    # Initialize deployment log
    deploy_log = DeploymentLog()
    deploy_log.add_metadata("InfraStandard Version", config['defaults']['infra_standard_version'])

    # Initialize execution log (server name will be updated later)
    timestamp_str = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    exec_log = ExecutionLog(f"deployment-{timestamp_str}", state.DRY_RUN)
    exec_log.log("INFO", f"Mode: {'DRY-RUN' if state.DRY_RUN else 'LIVE DEPLOYMENT'}")

    # Setup Azure environment (auth, subscription, clients, permissions, features)
    azure_env = setup_azure_environment(config, exec_log)
    deploy_log.add_metadata("Subscription ID", azure_env.subscription_id)
    deploy_log.add_metadata("Subscription Name", azure_env.subscription_name)

    # Scan existing servers to prevent ID conflicts
    used_ids = scan_existing_servers(azure_env.credential, azure_env.subscription_id, config)

    # Collect server configuration through interactive prompts
    server_config = collect_server_configuration(config, used_ids, azure_env, deploy_log, exec_log)

    # Update execution log with actual server name
    exec_log.server_name = server_config.server_name
    exec_log.log("INFO", f"Starting deployment for server: {server_config.server_name}")

    # Review configuration and confirm deployment
    resource_names = review_and_confirm_deployment(server_config, azure_env, deploy_log, config)

    # Deploy all Azure resources (tracks API calls even in dry-run mode)
    deployment_result = deploy_azure_resources(server_config, azure_env, resource_names, config, deploy_log, exec_log)

    # Handle dry-run vs live deployment differently
    if state.DRY_RUN:
        # Dry-run: Show what would be created and save logs locally
        print()
        print_header("Dry Run Complete")
        print(f"{Colors.GREEN}✓{Colors.NC} Configuration validated successfully")
        print(f"{Colors.GREEN}✓{Colors.NC} All prompts completed")
        print(f"{Colors.GREEN}✓{Colors.NC} API calls tracked (no resources created)")
        print()

        # Save logs for dry-run
        print_subheader("Saving Dry-Run Logs")

        # Save deployment log
        local_log_path = deploy_log.save_locally(server_config.server_name, suffix="dry-run")
        if local_log_path:
            print_success(f"Saved deployment log: {local_log_path}")
        else:
            print_warning("Failed to save deployment log")

        # Save execution log
        exec_log.log("INFO", "Dry-run complete - no resources created, API calls tracked")
        exec_log_path = exec_log.save()
        if exec_log_path:
            print_success(f"Saved execution log: {exec_log_path}")
        else:
            print_warning("Failed to save execution log")

        print()
        print(f"{Colors.CYAN}No resources were created (dry-run mode){Colors.NC}")
        print("\nRun without --dry-run to actually deploy these resources.")
        print(f"\nCheck logs for full API call details:")
        if local_log_path:
            print(f"  Deployment log: {local_log_path}")
        if exec_log_path:
            print(f"  Execution log: {exec_log_path}")

    else:
        # Live deployment: Display summary and save artifacts
        display_deployment_summary(
            server_config.server_name,
            deployment_result.public_ip_address,
            deployment_result.fqdn,
            server_config.private_key_path,
            server_config.admin_username,
            server_config.keyvault_name,
            deployment_result.storage_info,
            server_config.user_ip,
            config['nsg']['ssh_personal_fallback_ip'],
            deployment_result.public_ipv6_address
        )

        # Save deployment artifacts
        save_deployment_artifacts(
            deploy_log,
            server_config.server_name,
            deployment_result.storage_info['name'],
            deployment_result.storage_info['id'],
            azure_env.credential,
            azure_env.subscription_id
        )

        # Save execution log
        if exec_log:
            exec_log.log("INFO", "Deployment complete - all resources created successfully")
            exec_log_path = exec_log.save()
            if exec_log_path:
                print_success(f"Saved execution log: {exec_log_path}")
            else:
                print_warning("Failed to save execution log")
