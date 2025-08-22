import socket
from concurrent.futures import ThreadPoolExecutor

def scan_port(target, port, timeout=1):
    """
    Scan a single port on target to check if it's open.
    Returns True if open, False otherwise.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((target, port))
            return result == 0
    except Exception:
        return False

def port_scan(target, ports, threads=10, verbose=False):
    """
    Scans a list of ports on the target using threads.
    Returns a dict with port:number and status (open/closed).
    """
    open_ports = {}

    def scan_and_report(port):
        if verbose:
            print(f"Scanning port {port}...")
        if scan_port(target, port):
            open_ports[port] = "open"
            if verbose:
                print(f"[+] Port {port} is open.")
        else:
            if verbose:
                print(f"[-] Port {port} is closed.")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        executor.map(scan_and_report, ports)

    return open_ports
