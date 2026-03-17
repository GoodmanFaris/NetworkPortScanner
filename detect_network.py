import psutil
import ipaddress

def detect_network() -> str:
    for interface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:

            if addr.family.name == "AF_INET":

                ip = addr.address
                mask = addr.netmask
                
                if ip.startswith("127."):
                    continue

                network = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)

                return str(network)

    raise RuntimeError("Could not detect network")