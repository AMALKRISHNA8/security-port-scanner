from scanner import scan_port
from assessment import assess_service
from report_generator import generate_report


COMMON_SERVICES = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "Microsoft RPC",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
}


def identify_service(port):
    return COMMON_SERVICES.get(port, "Unknown")


def run_assessment(target, start_port, end_port):

    results = []

    print("\n" + "=" * 70)
    print("NETWORK SECURITY ASSESSMENT TOOL")
    print("=" * 70)
    print(f"Target: {target}")
    print(f"Ports: {start_port}-{end_port}")
    print("=" * 70)

    for port in range(start_port, end_port + 1):

        if scan_port(target, port):

            service = identify_service(port)

            # Version is currently unknown unless reliable
            # version evidence is available.
            version = None

            result = assess_service(
                port=port,
                service=service,
                version=version
            )

            results.append(result)

            print(f"\nPort: {result['port']}")
            print(f"Service: {result['service']}")
            print(f"Version: {result['version']}")
            print(f"Confidence: {result['confidence']}")
            print(f"Risk: {result['risk']}")
            print(f"Finding: {result['finding']}")
            print(f"Recommendation: {result['recommendation']}")

            if result["vulnerability"]:
                print("\nVULNERABILITY")
                print("-" * 40)
                print(f"CVE: {result['vulnerability']['cve']}")
                print(f"Severity: {result['vulnerability']['severity']}")
                print(
                    f"Description: "
                    f"{result['vulnerability']['description']}"
                )

    print("\n" + "=" * 70)
    print(f"Assessment completed. Open ports found: {len(results)}")
    print("=" * 70)

    report_path = generate_report(target, results)

    print("\nSecurity report generated:")
    print(report_path)

    return results


if __name__ == "__main__":

    target = input("Enter target IP address: ")

    run_assessment(
        target=target,
        start_port=1,
        end_port=1024
    )