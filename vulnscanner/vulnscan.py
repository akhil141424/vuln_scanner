import argparse
from colorama import init, Fore, Style
from scanner.port_scanner import port_scan
from scanner.service_banner import scan_services
from scanner.cve_lookup import query_vulnerabilities
from report.generator import generate_report

init(autoreset=True)  # Initialize colorama for colored output

def print_colored(text, color=Fore.WHITE, bold=False):
    style = Style.BRIGHT if bold else Style.NORMAL
    print(f"{style}{color}{text}{Style.RESET_ALL}")

def parse_ports(ports_str):
    ports = set()
    if not ports_str:
        return [22, 80, 443, 8080, 21, 25, 53, 110, 143]

    parts = ports_str.split(",")
    for part in parts:
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)

def main():
    parser = argparse.ArgumentParser(
        description="Python Vulnerability Scanner"
    )
    parser.add_argument('--target', required=True, help='Target IP or domain to scan')
    parser.add_argument('--ports', help='Comma-separated list or range: e.g. 22,80,443,8000-8100')
    parser.add_argument('--output', default='results.json', help='Base output filename')
    parser.add_argument('--scan-type', choices=['quick', 'full'], default='quick', help='Scan type')
    parser.add_argument('--cve-check', action='store_true', help='Perform CVE lookup')
    parser.add_argument('--verbose', action='store_true', help='Enable verbose output')
    parser.add_argument('--threads', type=int, default=10, help='Number of parallel threads')
    parser.add_argument(
        '--format',
        nargs='+',
        choices=['json', 'html', 'txt'],
        default=['json'],
        help='One or more report formats: json html txt'
    )

    args = parser.parse_args()

    print_colored(f"\nStarting vulnerability scan on {args.target}", Fore.CYAN, bold=True)
    print(Fore.CYAN + "=" * 50)

    ports = parse_ports(args.ports)

    if args.verbose:
        print_colored(f"\nScanning ports: {ports}", Fore.MAGENTA)

    open_ports = port_scan(args.target, ports, threads=args.threads, verbose=args.verbose)

    if not open_ports:
        print_colored("No open ports found!", Fore.RED, bold=True)
        return

    print_colored(f"\nFound {len(open_ports)} open ports\n", Fore.GREEN, bold=True)

    print_colored("Detecting services...\n", Fore.YELLOW, bold=True)
    services = scan_services(args.target, list(open_ports.keys()), verbose=args.verbose)

    print_colored("=" * 50, Fore.CYAN)
    print_colored("SCAN RESULTS:", Fore.CYAN, bold=True)
    print_colored("=" * 50, Fore.CYAN)

    for service in services:
        print_colored(f"Port {service['port']}: {service['service']} ({service['version']})", Fore.GREEN, bold=True)
        if service['banner'] and args.verbose:
            print_colored(f"  Banner: {service['banner'][:100]}...", Fore.WHITE)

    vulns_by_port = {}

    if args.cve_check:
        print_colored("\nChecking for known vulnerabilities...\n", Fore.YELLOW, bold=True)
        for service in services:
            print_colored(f"Querying vulnerabilities for service: {service['service']} version: {service['version']}", Fore.BLUE)
            vulnerabilities = query_vulnerabilities(service['service'], service['version'])
            print_colored(f"Results count: {len(vulnerabilities)}", Fore.MAGENTA)

            if vulnerabilities:
                print_colored(f"Vulnerabilities for port {service['port']} ({service['service']} {service['version']}):", Fore.RED, bold=True)
                for vuln in vulnerabilities:
                    print_colored(f" - {vuln['cve_id']}: {vuln['title']}", Fore.RED)
                    if vuln['link']:
                        print_colored(f"   Link: {vuln['link']}", Fore.CYAN)
            else:
                print_colored(f"No known vulnerabilities found for port {service['port']} ({service['service']}).", Fore.GREEN)

            vulns_by_port[service['port']] = vulnerabilities

    print_colored("\nGenerating reports...\n", Fore.YELLOW, bold=True)

    for fmt in args.format:
        base_name = args.output.rsplit('.', 1)[0]
        filename = f"{base_name}.{fmt}"
        generate_report(filename, services, vulns_by_port, report_format=fmt)

if __name__ == '__main__':
    main()
