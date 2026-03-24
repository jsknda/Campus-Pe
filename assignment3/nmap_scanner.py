# nmap_scanner.py

import subprocess
import platform
import re
import sys
from datetime import datetime


def check_nmap_installed():
    """
    Check whether Nmap is installed on the system by running 'nmap --version'.
    Returns True if installed, False otherwise.
    """
    try:
        result = subprocess.run(
            ["nmap", "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            # Extract and show versuon from output
            version_line = result.stdout.splitlines()[0]
            print(f"Nmap is installed  ({version_line})")
            return True
        else:
            return False

    except FileNotFoundError:
        # nmap binary not found in path
        return False
    except Exception as e:
        print(f"Error checking Nmap: {e}")
        return False


def build_nmap_command(target, scan_type, port_range=None):
    """
    Build the nmap command list based on the selected scan type.

    scan_type options:
        1 - Basic host discovery (-sn): just checks if hosts are up, no port scan
        2 - Default port scan (ports 1-1000)
        3 - Custom port range (user specifies start-end)
        4 - Service version detection (-sV): detects software running on open ports
        5 - OS detection (-O): tries to guess the OS (needs root/admin)
    """
    base = ["nmap"]

    if scan_type == "1":
        # Host discovery only and no port scanning
        base += ["-sn", target]

    elif scan_type == "2":
        # Default port scan on ports 1 to 1000
        base += ["-p", "1-1000", target]

    elif scan_type == "3":
        # Custom port range provided by user
        if port_range:
            base += ["-p", port_range, target]
        else:
            base += ["-p", "1-1000", target]

    elif scan_type == "4":
        # Service version detection
        base += ["-sV", target]

    elif scan_type == "5":
        # OS detection - requires administrator/root privileges
        base += ["-O", target]

    else:
        # Fall back to basic scan if choice is invalid
        base += [target]

    return base


def run_nmap_scan(target, scan_type, port_range=None):
    """
    Execute the Nmap command and return the output.
    Returns a tuple of (output_string, success_boolean).
    """
    command = build_nmap_command(target, scan_type, port_range)

    print(f"\nRunning: {' '.join(command)}")
    print("Scanning... (this may take a while depending on the target)\n")

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120  # Give Nmap up to 2 minutes before giving up
        )

        if result.returncode == 0:
            return result.stdout, True
        else:
            error_msg = result.stderr.strip() if result.stderr else "Unknown error"
            return error_msg, False

    except subprocess.TimeoutExpired:
        return "Scan timed out after 120 seconds.", False
    except PermissionError:
        return "Permission denied. Try running with administrator/root privileges.", False
    except Exception as e:
        return f"Unexpected error: {str(e)}", False


def parse_port_results(output):
    """
    Extract open port information from Nmap output.
    Returns a list of formatted strings like '22/tcp   open   ssh'
    """
    open_ports = []

    # Nmap formats open ports like: "22/tcp   open  ssh"
    port_pattern = re.compile(r"(\d+/\w+)\s+(open|filtered)\s+(\S+)")

    for line in output.splitlines():
        match = port_pattern.search(line)
        if match:
            port = match.group(1)
            state = match.group(2)
            service = match.group(3)
            open_ports.append(f"{port:<15} {state:<10} {service}")

    return open_ports


def display_results(output, scan_type):
    """
    Display the Nmap scan results in a readable way.
    Port scans get a formatted table. Other scans show the full Nmap output.
    """
    print("\n" + "=" * 55)
    print("              SCAN RESULTS")
    print("=" * 55)

    if scan_type in ("2", "3", "4"):
        # Show a clean port table for port-based scans
        open_ports = parse_port_results(output)

        if open_ports:
            print(f"{'PORT':<15} {'STATE':<10} {'SERVICE'}")
            print("-" * 40)
            for port_line in open_ports:
                print(port_line)
            print(f"\nTotal open/filtered ports: {len(open_ports)}")
        else:
            print("No open ports found in the scan range.")

    else:
        # For host discovery and OS detection, show raw Nmap output
        print(output)

    print("=" * 55)


def save_to_file(output, target, filename=None):
    """
    Save the raw Nmap scan output to a text file.
    Auto-generates a filename with timestamp if none is provided.
    """
    if not filename:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = target.replace("/", "_")  # Avoid issues with CIDR slashes in filenames
        filename = f"nmap_{safe_target}_{timestamp}.txt"

    try:
        with open(filename, "w") as f:
            f.write("Nmap Scan Results\n")
            f.write(f"Target: {target}\n")
            f.write(f"Scanned on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 55 + "\n\n")
            f.write(output)

        print(f"\nResults saved to: {filename}")

    except IOError as e:
        print(f"Could not write file: {e}")


def show_scan_menu():
    """
    Display the scan type menu and return the user's choice as a string.
    """
    print("\nSelect scan type:")
    print("  1. Basic Host Discovery (-sn)         [just checks if host is alive]")
    print("  2. Port Scan (ports 1-1000)            [default range]")
    print("  3. Custom Port Range Scan              [you specify ports]")
    print("  4. Service Version Detection (-sV)     [detect running services]")
    print("  5. OS Detection (-O)                   [requires root/admin]")
    return input("\nEnter choice (1-5): ").strip()

if __name__ == "__main__":
    print("=" * 40)
    print("         === Nmap Scanner ===")
    print("=" * 40)
    print(f"Running on: {platform.system()}\n")

    # Step 1: Verify Nmap is installed before anything else
    if not check_nmap_installed():
        print("\nNmap is NOT installed on this system.")
        print("Install instructions:")
        print("  Windows : https://nmap.org/download.html")
        print("  Linux   : sudo apt-get install nmap")
        print("  Mac     : brew install nmap")
        sys.exit(1)

    # Step 2: Get the target IP or network range from user
    print()
    target = input("Enter target IP or network (e.g. 192.168.1.1 or 192.168.1.0/24): ").strip()
    if not target:
        print("No target entered. Exiting.")
        sys.exit(1)

    # Step 3: Show the scan menu and get user's choice
    scan_choice = show_scan_menu()

    if scan_choice not in ("1", "2", "3", "4", "5"):
        print("Invalid choice. Defaulting to basic port scan.")
        scan_choice = "2"

    # Step 4: If custom port range is selected, ask for it
    port_range = None
    if scan_choice == "3":
        port_range = input("Enter port range (e.g. 20-500): ").strip()
        if not port_range:
            print("No range entered. Using 1-1000.")
            port_range = "1-1000"

    # Step 5: Run the actual Nmap scan
    output, success = run_nmap_scan(target, scan_choice, port_range)

    if success:
        print("Scan completed successfully!")
        display_results(output, scan_choice)

        # Step 6: Ask if user wants to save results
        save_choice = input("\nSave results to file? (y/n): ").strip().lower()
        if save_choice == "y":
            custom_name = input("Enter filename (or press Enter for auto-name): ").strip()
            if custom_name:
                save_to_file(output, target, custom_name)
            else:
                save_to_file(output, target)
    else:
        print(f"\nScan failed: {output}")
        print("Tip: Some scan types (like -O) require running as administrator/root.")
