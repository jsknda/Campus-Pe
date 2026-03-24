# arp_scanner.py

import subprocess
import platform
import re
import sys
from datetime import datetime


def get_arp_command():
    """
    Return the correct arp command for the current operating system.
    Windows uses 'arp -a', Linux and Mac also use 'arp -a' but output format differs.
    """
    os_type = platform.system().lower()

    if os_type == "windows":
        return ["arp", "-a"]
    elif os_type == "darwin":
        # mac
        return ["arp", "-a"]
    else:
        return ["arp", "-n"]


def run_arp_command():
    """
    Execute the arp command and return the raw output as a string.
    Returns None if the command fails.
    """
    command = get_arp_command()

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10
        )

        if result.returncode == 0:
            return result.stdout
        else:
            print(f"ARP command failed: {result.stderr.strip()}")
            return None

    except subprocess.TimeoutExpired:
        print("Error: ARP command timed out.")
        return None
    except FileNotFoundError:
        print("Error: 'arp' command not found on this system.")
        return None
    except Exception as e:
        print(f"Unexpected error: {e}")
        return None


def parse_arp_output(raw_output):
    """
    Parse the raw ARP output and extract IP - MAC address pairs.
    Returns a list of dictionaries with 'ip' and 'mac' keys.

    The regex handles common formats:
    - Windows:  192.168.1.1    AA-BB-CC-DD-EE-FF    dynamic
    - Linux:    192.168.1.1    ether  aa:bb:cc:dd:ee:ff
    - Mac:      ? (192.168.1.1) at aa:bb:cc:dd:ee:ff
    """
    entries = []

    # Regex to find IP addresses
    ip_pattern = r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"

    # Regex to find MAC addresses in aa:bb:cc:dd:ee:ff or aa-bb-cc-dd-ee-ff format
    mac_pattern = r"([0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2})"

    # Go through each line of the ARP output
    for line in raw_output.splitlines():
        ip_match = re.search(ip_pattern, line)
        mac_match = re.search(mac_pattern, line)

        # Only add an entry if we found both an on IP and a MAC on the same line
        if ip_match and mac_match:
            ip = ip_match.group(1)
            mac = mac_match.group(1).upper()  # Normalize MAC to uppercase

            if mac.replace(":", "").replace("-", "") == "FFFFFFFFFFFF":
                continue

            entries.append({
                "ip": ip,
                "mac": mac
            })

    return entries


def display_results(entries):
    """
    Print the IP-MAC mapping table in a readable format.
    """
    if not entries:
        print("No ARP entries found.")
        return

    # Print the table header
    print("\n" + "=" * 50)
    print(f"{'IP Address':<20} {'MAC Address'}")
    print("-" * 50)

    for entry in entries:
        print(f"{entry['ip']:<20} {entry['mac']}")

    print("=" * 50)
    print(f"\nTotal ARP entries found: {len(entries)}\n")


def save_to_file(entries, filename=None):
    """
    Save the ARP scan results to a text file.
    If no filename is given, it creates one using the current timestamp.
    """
    if not filename:
        # Generate a time stamp filename automatically
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"arp_results_{timestamp}.txt"

    try:
        with open(filename, "w") as f:
            f.write("ARP Scan Results\n")
            f.write(f"Scanned on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 50 + "\n")
            f.write(f"{'IP Address':<20} {'MAC Address'}\n")
            f.write("-" * 50 + "\n")

            for entry in entries:
                f.write(f"{entry['ip']:<20} {entry['mac']}\n")

            f.write("=" * 50 + "\n")
            f.write(f"Total entries: {len(entries)}\n")

        print(f"Results saved to: {filename}")

    except IOError as e:
        print(f"Could not save file: {e}")


if __name__ == "__main__":
    print("=" * 40)
    print("         === ARP Scanner ===")
    print("=" * 40)
    print(f"Running on: {platform.system()}\n")

    print("Retrieving ARP table from system...")

    # Step 1: Run the arp command
    raw_output = run_arp_command()

    if raw_output is None:
        print("Failed to retrieve ARP table. Exiting.")
        sys.exit(1)

    # Step 2: Parse the raw output into structured data
    entries = parse_arp_output(raw_output)

    # Step 3: Display results in a table
    display_results(entries)

    # Step 4: Ask user if they want to save the results
    if entries:
        save_choice = input("Save results to file? (y/n): ").strip().lower()
        if save_choice == "y":
            custom_name = input("Enter filename (or press Enter for auto-name): ").strip()
            if custom_name:
                save_to_file(entries, custom_name)
            else:
                save_to_file(entries)
