import socket
import re
from concurrent.futures import ThreadPoolExecutor


def grab_banner(target, port, timeout=3):
    """
    Attempts to grab service banner from an open port.
    Returns service information or None.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((target, port))
            
            # Send common probes based on port
            if port == 80 or port == 8080:
                s.send(b"GET / HTTP/1.1\r\nHost: " + target.encode() + b"\r\n\r\n")
            elif port == 443:
                # For HTTPS, we'll just try to get basic info
                pass
            elif port == 21:  # FTP
                pass  # FTP usually sends banner automatically
            elif port == 22:  # SSH
                pass  # SSH sends banner automatically
            elif port == 25:  # SMTP
                pass  # SMTP sends banner automatically
            else:
                # Generic probe
                s.send(b"\r\n")
            
            banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner if banner else None
            
    except Exception as e:
        return None


def identify_service(port, banner):
    """
    Attempts to identify service type and version from banner.
    Returns dict with service info.
    """
    service_info = {
        'port': port,
        'service': 'unknown',
        'version': 'unknown',
        'banner': banner or ''
    }
    
    if not banner:
        # Fallback to common port mappings
        common_ports = {
            22: 'ssh', 80: 'http', 443: 'https', 21: 'ftp', 
            25: 'smtp', 53: 'dns', 110: 'pop3', 143: 'imap',
            993: 'imaps', 995: 'pop3s', 8080: 'http-alt'
        }
        service_info['service'] = common_ports.get(port, 'unknown')
        return service_info
    
    banner_lower = banner.lower()
    
    # HTTP detection
    if 'http' in banner_lower or banner.startswith('HTTP/'):
        service_info['service'] = 'http'
        # Try to extract server info
        if 'server:' in banner_lower:
            server_match = re.search(r'server:\s*([^\r\n]+)', banner, re.IGNORECASE)
            if server_match:
                service_info['version'] = server_match.group(1).strip()
    
    # SSH detection
    elif 'ssh' in banner_lower:
        service_info['service'] = 'ssh'
        ssh_match = re.search(r'SSH-[\d.]+-(.+)', banner)
        if ssh_match:
            service_info['version'] = ssh_match.group(1).strip()
    
    # FTP detection
    elif 'ftp' in banner_lower:
        service_info['service'] = 'ftp'
        if banner.startswith('220'):
            service_info['version'] = banner[4:].strip()
    
    # SMTP detection
    elif 'smtp' in banner_lower or banner.startswith('220'):
        service_info['service'] = 'smtp'
        if banner.startswith('220'):
            service_info['version'] = banner[4:].strip()
    
    return service_info


def scan_services(target, open_ports, threads=5, verbose=False):
    """
    Scan services on open ports and return service information.
    """
    services = []
    
    def scan_service(port):
        if verbose:
            print(f"Grabbing banner for port {port}...")
        
        banner = grab_banner(target, port)
        service_info = identify_service(port, banner)
        services.append(service_info)
        
        if verbose:
            print(f"[+] Port {port}: {service_info['service']} - {service_info['version']}")
    
    with ThreadPoolExecutor(max_workers=threads) as executor:
        executor.map(scan_service, open_ports)
    
    return services
