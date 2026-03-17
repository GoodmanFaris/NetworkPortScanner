CRITICAL_PORTS = {
    23: "TELNET", 
    445: "SMB", 
    3389: "RDP", 
    3306: "MySQL", 
    6379: "Redis", 
    27017: "MongoDB"
}

HIGH_RISK_PORTS = {
    21: "FTP",
    23: "TELNET",
    25: "SMTP (open relay risk)",
    53: "DNS (misconfig risk)",
    110: "POP3",
    135: "RPC",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB"
}

MEDIUM_RISK_PORTS = {
    80: "HTTP",
    81: "Alt HTTP",
    443: "HTTPS",
    8080: "HTTP Proxy",
    8443: "HTTPS Alt",
    8000: "Dev Server",
    8888: "Jupyter Notebook",
    9200: "Elasticsearch",
    5000: "Flask Dev Server",
    3000: "Node Dev Server"
}

def analyze_ports(open_ports):
    results = []

    for p in open_ports:
        port = p["port"]

        if port in CRITICAL_PORTS:
            rish = "CRITICAL"
        if port in HIGH_RISK_PORTS:
            risk = "HIGH"
        elif port in MEDIUM_RISK_PORTS:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        results.append({
            "port": port,
            "protocol": p.get("protocol", "tcp"),
            "service": p["service"],
            "risk": risk
        })

    return results