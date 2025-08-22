import os
import requests

VULNERS_API_URL = "https://vulners.com/api/v4/audit/software/"

API_KEY = os.getenv('VULNERS_API_KEY')

if not API_KEY:
    raise ValueError("VULNERS_API_KEY environment variable not set.")

HEADERS = {
    "Content-Type": "application/json",
    "X-Api-Key": API_KEY
}

def query_vulnerabilities(service, version):
    if not service:
        return []

    payload = {
        "software": [
            {
                "product": service.lower(),
                "version": version.lower()
            }
        ],
        "fields": []
    }

    try:
        response = requests.post(VULNERS_API_URL, json=payload, headers=HEADERS)
        response.raise_for_status()
        data = response.json()

        results = []
        vulns = data.get('data', {}).get('vulnerabilities', [])
        for vuln in vulns:
            cve_id = vuln.get('id', 'Unknown')
            title = vuln.get('title', 'No title')
            link = f"https://vulners.com/cve/{cve_id}" if cve_id else ''
            results.append({'cve_id': cve_id, 'title': title, 'link': link})
        return results

    except Exception as e:
        print(f"Error querying Vulners API: {e}")
        return []
