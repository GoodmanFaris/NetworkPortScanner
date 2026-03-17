import nmap


def scan_ports(host: str, port_range: str):
    nm = nmap.PortScanner()
    nm.scan(hosts=host, ports=port_range, arguments="-sT -T4")

    open_ports = []

    if host not in nm.all_hosts():
        return open_ports

    for proto in nm[host].all_protocols():
        ports = nm[host][proto].keys()

        for port in ports:
            port_info = nm[host][proto][port]

            if port_info["state"] == "open":
                open_ports.append({
                    "port": port,
                    "protocol": proto,
                    "service": port_info["name"]
                })

    return open_ports