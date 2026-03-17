def save_hosts_to_file(hosts: list[str], filename: str = "reports/hosts.txt") -> None:
    with open(filename, "w") as file:
        for host in hosts:
            file.write(host + "\n")

    print(f"[+] Hosts saved to {filename}")

def save_port_report_to_file(scan_results: dict, filename: str = "reports/port_report.txt") -> None:
    with open(filename, "w") as file:
        file.write("PORT SCAN REPORT\n")
        file.write("=" * 50 + "\n")

        for host, ports in scan_results.items():
            file.write(f"\nHost: {host}\n")

            if not ports:
                file.write("  No open ports found.\n")
                continue

            for p in ports:
                file.write(
                    f"  {p['port']}/{p.get('protocol', 'tcp')}  "
                    f"{p['service']}  Risk:{p['risk']}\n"
                )

    print(f"[+] Port report saved to {filename}")