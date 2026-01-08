import nmap
import socket
import json
from datetime import datetime
from pathlib import Path

# -----------------------------
# Config
# -----------------------------
OUTPUT_DIR = Path("output")
TEMPLATE_DIR = Path("templates")
OUTPUT_DIR.mkdir(exist_ok=True)

# -----------------------------
# Risk Intelligence
# -----------------------------
WEAK_PORTS = {
    21: "FTP service exposed",
    23: "Telnet service exposed",
    25: "SMTP service exposed",
    445: "SMB service exposed",
    3389: "RDP service exposed"
}

OWASP_MAPPING = {
    21: "A05:2021 – Security Misconfiguration",
    23: "A02:2021 – Cryptographic Failures",
    25: "A06:2021 – Vulnerable and Outdated Components",
    445: "A05:2021 – Security Misconfiguration",
    3389: "A05:2021 – Security Misconfiguration"
}

OUTDATED_SERVICES = {
    "apache": "2.4",
    "nginx": "1.24",
    "openssh": "9"
}

def calculate_cvss(port):
    if port in [21, 23]:
        return 8.5
    if port in [445, 3389]:
        return 7.5
    if port == 25:
        return 6.5
    return 4.0

# -----------------------------
# Resolve domain to IP
# -----------------------------
def resolve_target(target):
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return target

# -----------------------------
# Run Nmap Scan
# -----------------------------
def run_scan(target):
    nm = nmap.PortScanner()
    nm.scan(
        hosts=target,
        arguments="-sS -sV -Pn --top-ports 1000"
    )
    return nm

# -----------------------------
# Analyze Results
# -----------------------------
def analyze_scan(nm):
    findings = []

    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port in nm[host][proto]:
                service = nm[host][proto][port].get("product", "Unknown")
                version = nm[host][proto][port].get("version", "Unknown")

                if port in WEAK_PORTS:
                    cvss = calculate_cvss(port)
                    findings.append({
                        "port": port,
                        "issue": WEAK_PORTS[port],
                        "service": service,
                        "version": version,
                        "cvss": cvss,
                        "severity": "High" if cvss >= 7 else "Medium",
                        "owasp": OWASP_MAPPING.get(port, "Not Mapped")
                    })

                for svc in OUTDATED_SERVICES:
                    if svc in service.lower() and version != "Unknown":
                        findings.append({
                            "port": port,
                            "issue": f"Potential outdated {service}",
                            "service": service,
                            "version": version,
                            "cvss": 6.0,
                            "severity": "Medium",
                            "owasp": "A06:2021 – Vulnerable and Outdated Components"
                        })

    return findings

# -----------------------------
# Export JSON
# -----------------------------
def export_json(target, ip, findings):
    data = {
        "target": target,
        "resolved_ip": ip,
        "scan_type": "External Network Scan",
        "date": datetime.now().isoformat(),
        "findings": findings
    }

    with open(OUTPUT_DIR / "report.json", "w") as f:
        json.dump(data, f, indent=4)

# -----------------------------
# Generate HTML Report
# -----------------------------
def generate_html(target, ip, findings):
    date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(TEMPLATE_DIR / "front_page.html") as f:
        front_page = f.read()

    with open(TEMPLATE_DIR / "report_body.html") as f:
        body = f.read()

    rows = ""
    for fnd in findings:
        rows += f"""
        <tr>
            <td>{fnd['port']}</td>
            <td>{fnd['issue']}</td>
            <td>{fnd['service']}</td>
            <td>{fnd['version']}</td>
            <td>{fnd['cvss']}</td>
            <td>{fnd['severity']}</td>
            <td>{fnd['owasp']}</td>
        </tr>
        """

    if not rows:
        rows = "<tr><td colspan='7'>No significant issues detected</td></tr>"

    html = (
        front_page.replace("{{TARGET}}", target)
                  .replace("{{IP}}", ip)
                  .replace("{{DATE}}", date)
        +
        body.replace("{{ROWS}}", rows)
    )

    with open(OUTPUT_DIR / "report.html", "w") as f:
        f.write(html)

# -----------------------------
# Main
# -----------------------------
if __name__ == "__main__":
    target = input("Enter domain / IP / CIDR: ").strip()
    ip = resolve_target(target)

    print(f"[+] Scanning: {ip}")
    nm = run_scan(ip)

    findings = analyze_scan(nm)

    export_json(target, ip, findings)
    generate_html(target, ip, findings)

    print("[+] Scan completed successfully")
    print("[+] Reports saved in /output directory")
