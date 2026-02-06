import socket
from datetime import datetime

TARGET = "127.0.0.1"
PORTS = [80, 135, 445, 5000]

def scan_port(ip: str, port: int, timeout: float = 0.2) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0

def main():
    print(f"[*] Port scanning {TARGET} at {datetime.now()}")
    open_ports = []
    for p in PORTS:
        if scan_port(TARGET, p):
            open_ports.append(p)
            print(f"[+] Open port: {p}")

    print("\n=== Scan Summary ===")
    print(f"Open ports: {open_ports if open_ports else 'None detected'}")

if __name__ == "__main__":
    main()
