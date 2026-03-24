# ping_scanner.py

import subprocess
import platform
import re
import sys


def get_ping_command(host, count=4):
    """
    Build the correct ping command based on the operating system.
    Windows uses -n for packet count, Linux/Mac uses -c.
    """
    os_type = platform.system().lower()

    if os_type == "windows":
        command = ["ping", "-n", str(count), host]
    else:
        # for both Linux and macOS
        command = ["ping", "-c", str(count), host]

    return command


def parse_ping_output(output, os_type):
    """
    Extract the average response time from the ping output.
    The format is different on Windows vs Linux/Mac, so we handle both cases.
    """
    avg_time = None

    if os_type == "windows":
        match = re.search(r"Average = (\d+)ms", output)
        if match:
            avg_time = match.group(1) + "ms"
    else:
        # Linux and Mac output example: "rtt min/avg/max/mdev = 10.1/15.2/20.3/3.1 ms"
        match = re.search(r"min/avg/max.*?= [\d.]+/([\d.]+)/", output)
        if match:
            avg_time = match.group(1) + "ms"

    return avg_time


def scan_host(host):
    """
    Ping a single host and return a result dictionary.
    Contains host name, reachability status, and average round-trip time.
    """
    os_type = platform.system().lower()
    command = get_ping_command(host)

    print(f"  Pinging {host}...")

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15  # No longer than 15 seconds per host
        )

        if result.returncode == 0:
            avg_time = parse_ping_output(result.stdout, os_type)
            return {
                "host": host,
                "status": "Reachable",
                "avg_time": avg_time if avg_time else "N/A"
            }
        else:
            return {
                "host": host,
                "status": "Unreachable",
                "avg_time": "N/A"
            }

    except subprocess.TimeoutExpired:
        # The command run long
        return {
            "host": host,
            "status": "Timeout",
            "avg_time": "N/A"
        }
    except Exception as e:
        # Catch unexcpected errors
        return {
            "host": host,
            "status": f"Error: {str(e)}",
            "avg_time": "N/A"
        }


def display_results(results):
    """
    Print a formatted table of scan results and a summary at the end.
    """
    print("\n" + "=" * 55)
    print(f"{'Host':<28} {'Status':<15} {'Avg Response'}")
    print("-" * 55)

    for r in results:
        print(f"{r['host']:<28} {r['status']:<15} {r['avg_time']}")

    print("=" * 55)

    # Count how many hosts were reachable
    reachable_count = sum(1 for r in results if r["status"] == "Reachable")
    print(f"\nSummary: {reachable_count} out of {len(results)} host(s) reachable\n")

if __name__ == "__main__":
    print("=" * 40)
    print("         === Ping Scanner ===")
    print("=" * 40)
    print(f"Running on: {platform.system()}\n")

    choice = input("Ping single host? (y/n): ").strip().lower()

    results = []

    if choice == "y":
        host = input("Enter hostname or IP: ").strip()
        if not host:
            print("Error: You didn't enter anything.")
            sys.exit(1)

        results.append(scan_host(host))

    else:
        # Multiple host mode where it keeps asking until user enters a blank line
        print("\nEnter one host per line. Leave blank and press Enter when done.")
        hosts = []
        while True:
            h = input("  Host: ").strip()
            if h == "":
                break
            hosts.append(h)

        if not hosts:
            print("No hosts entered. Exiting.")
            sys.exit(1)

        print(f"\nScanning {len(hosts)} host(s)...\n")
        for host in hosts:
            results.append(scan_host(host))

    # Display the final result
    display_results(results)
