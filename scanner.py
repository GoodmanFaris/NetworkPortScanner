from datetime import datetime
from network_discovery import discover_hosts
from port_scanner import scan_ports
from risk_analyzer import analyze_ports
from save_to_file import save_hosts_to_file, save_port_report_to_file
from detect_network import detect_network

NETWORK = detect_network()
PORT_RANGE = "1-1024"


def main():

    print("Network Exposure Scanner")
    print("Started:", datetime.now())

    network = detect_network()
    print("Detected network:", network)

    hosts = discover_hosts(network)

    if not hosts:
        print("[!] No live hosts found.")
        return

    print("\nLive hosts:")
    for h in hosts:
        print("-", h)

    save_hosts_to_file(hosts)

    scan_results = {}

    for host in hosts:

        print(f"\nScanning {host}")

        ports = scan_ports(host, PORT_RANGE)
        analyzed = analyze_ports(ports)

        scan_results[host] = analyzed

        for p in analyzed:
            print(f"{p['port']} {p['service']} Risk:{p['risk']}")

    save_port_report_to_file(scan_results)

if __name__ == "__main__":
    main()