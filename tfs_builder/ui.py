"""Terminal output and low-level prompt primitives."""

import os
from typing import Dict, List, Tuple

from .constants import Colors


def enable_windows_ansi():
    """Enable ANSI escape codes on Windows"""
    if os.name == 'nt':
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            # Enable ANSI escape sequences on Windows 10+
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        except Exception:
            pass


def clear_screen():
    """Clear the terminal screen"""
    if os.name == 'nt':
        os.system('cls')
    else:
        print('\033[2J\033[H', end='', flush=True)


def print_status_bar(selections: Dict[str, str], server_name: str = None):
    """Print a compact status bar showing current selections"""
    print(f"{Colors.BOLD}Azure Server Builder for Laravel Forge{Colors.NC}")
    print(f"{Colors.CYAN}{'─' * 60}{Colors.NC}")

    if server_name:
        print(f"{Colors.GREEN}Server: {Colors.BOLD}{server_name}{Colors.NC}")
    elif selections:
        parts = []
        for key, val in selections.items():
            if val:
                parts.append(f"{key}: {Colors.BOLD}{val}{Colors.NC}")
        if parts:
            print(" │ ".join(parts))

    print(f"{Colors.CYAN}{'─' * 60}{Colors.NC}")


def print_header(text: str):
    """Print a section header"""
    print(f"\n{Colors.BOLD}{'=' * 60}{Colors.NC}")
    print(f"{Colors.BOLD}{text}{Colors.NC}")
    print(f"{Colors.BOLD}{'=' * 60}{Colors.NC}\n")


def print_subheader(text: str):
    """Print a subsection header"""
    print(f"\n{Colors.CYAN}{text}{Colors.NC}")
    print(f"{Colors.CYAN}{'-' * len(text)}{Colors.NC}")


def print_success(text: str):
    """Print success message"""
    print(f"{Colors.GREEN}[OK] {text}{Colors.NC}")


def print_warning(text: str):
    """Print warning message"""
    print(f"{Colors.YELLOW}[WARNING] {text}{Colors.NC}")


def print_error(text: str):
    """Print error message"""
    print(f"{Colors.RED}[ERROR] {text}{Colors.NC}")


def print_info(text: str):
    """Print info message"""
    print(f"{Colors.BLUE}[INFO] {text}{Colors.NC}")


def prompt(text: str, default: str = None) -> str:
    """Prompt user for input with optional default"""
    if default:
        result = input(f"{text} [{default}]: ").strip()
        return result if result else default
    else:
        return input(f"{text}: ").strip()


def prompt_yes_no(text: str, default: bool = True) -> bool:
    """Prompt for yes/no response"""
    default_str = "Y/n" if default else "y/N"
    result = input(f"{text} [{default_str}]: ").strip().lower()
    if not result:
        return default
    return result in ('y', 'yes')


def prompt_choice(options: List[Dict], prompt_text: str, default_index: int = None) -> Dict:
    """Prompt user to select from a list of options"""
    print(f"\n{prompt_text}")

    for i, opt in enumerate(options, 1):
        name = opt.get('name', opt.get('code', ''))
        desc = opt.get('description', '')
        extra = opt.get('extra', '')

        line = f"  {i}. {name}"
        if desc:
            line += f" - {desc}"
        if extra:
            line += f" {extra}"

        if default_index == i:
            line += f" {Colors.CYAN}(default){Colors.NC}"

        print(line)

    while True:
        default_str = str(default_index) if default_index else ""
        choice = prompt("\nChoice", default_str)

        try:
            idx = int(choice) - 1
            if 0 <= idx < len(options):
                return options[idx]
        except ValueError:
            pass

        print_error(f"Please enter a number between 1 and {len(options)}")


def prompt_custom_disk_config() -> Tuple[Dict[str, int], str]:
    """
    Prompt user to configure a custom disk (tier, redundancy, size).

    Returns:
        Tuple of (disk_config_dict, disk_type_string)
        disk_config_dict has 'gb' key
        disk_type_string is the Azure SKU (e.g., 'Premium_LRS')
    """
    # Valid Azure disk sizes from 64GB to 2TB
    VALID_DISK_SIZES = [64, 128, 256, 512, 1024, 2048]

    # Step 1: Select disk tier (Standard SSD or Premium SSD)
    tier_options = [
        {'name': 'Standard SSD', 'code': 'StandardSSD', 'description': 'Cost-effective, good performance'},
        {'name': 'Premium SSD', 'code': 'Premium', 'description': 'High performance, low latency'}
    ]
    selected_tier = prompt_choice(tier_options, "Disk Tier:", 1)

    # Step 2: Select redundancy (LRS or ZRS)
    redundancy_options = [
        {'name': 'LRS (Locally Redundant)', 'code': 'LRS', 'description': '3 copies in one zone'},
        {'name': 'ZRS (Zone Redundant)', 'code': 'ZRS', 'description': '3 copies across zones'}
    ]
    selected_redundancy = prompt_choice(redundancy_options, "Redundancy:", 1)

    # Step 3: Select disk size
    size_options = [
        {'name': f"{size} GB", 'gb': size}
        for size in VALID_DISK_SIZES
    ]
    selected_size = prompt_choice(size_options, "Disk Size:", 1)

    # Build the Azure disk type SKU
    disk_type = f"{selected_tier['code']}_{selected_redundancy['code']}"

    return ({'gb': selected_size['gb']}, disk_type)
