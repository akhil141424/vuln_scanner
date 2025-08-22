import json
from datetime import datetime

def generate_json_report(filename, services, vulnerabilities):
    report = []

    for service in services:
        port = service.get('port')
        report.append({
            "port": port,
            "service": service.get('service'),
            "version": service.get('version'),
            "banner": service.get('banner'),
            "vulnerabilities": vulnerabilities.get(port, [])
        })

    with open(filename, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=4)

    print(f"JSON report saved to {filename}")

def generate_txt_report(filename, services, vulnerabilities):
    lines = []
    lines.append(f"Scan Report - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    for service in services:
        port = service.get('port')
        lines.append(f"Port {port}: {service.get('service')} ({service.get('version')})")
        lines.append(f"Banner: {service.get('banner')}")
        vulns = vulnerabilities.get(port, [])
        if vulns:
            lines.append("Vulnerabilities:")
            for v in vulns:
                lines.append(f" - {v['cve_id']}: {v['title']}")
                if v.get('link'):
                    lines.append(f"   Link: {v['link']}")
        else:
            lines.append("No known vulnerabilities found.")
        lines.append("-" * 40)

    with open(filename, 'w', encoding='utf-8') as f:
        f.write("\n".join(lines))

    print(f"TXT report saved to {filename}")

def generate_html_report(filename, services, vulnerabilities):
    html = f"<html><head><title>Scan Report</title></head><body><h1>Scan Report</h1><p>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>"

    for service in services:
        port = service.get('port')
        html += f"<h2>Port {port}: {service.get('service')} ({service.get('version')})</h2>"
        html += f"<p><b>Banner:</b> {service.get('banner')}</p>"

        vulns = vulnerabilities.get(port, [])
        if vulns:
            html += "<p><b>Vulnerabilities:</b><ul>"
            for v in vulns:
                link_html = f'<a href="{v["link"]}">{v["cve_id"]}</a>' if v.get('link') else v["cve_id"]
                html += f"<li>{link_html}: {v['title']}</li>"
            html += "</ul></p>"
        else:
            html += "<p>No known vulnerabilities found.</p>"

    html += "</body></html>"

    with open(filename, 'w', encoding='utf-8') as f:
        f.write(html)

    print(f"HTML report saved to {filename}")

def generate_report(filename, services, vulnerabilities, report_format='json'):
    if report_format == 'json':
        generate_json_report(filename, services, vulnerabilities)
    elif report_format == 'txt':
        generate_txt_report(filename, services, vulnerabilities)
    elif report_format == 'html':
        generate_html_report(filename, services, vulnerabilities)
    else:
        print(f"Unsupported report format: {report_format}")
