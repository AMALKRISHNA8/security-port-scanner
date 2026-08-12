from datetime import datetime
import os


def generate_report(target, results):
    os.makedirs("reports", exist_ok=True)

    filename = "reports/security_assessment_report.txt"

    with open(filename, "w", encoding="utf-8") as report:

        report.write("NETWORK SECURITY ASSESSMENT REPORT\n")
        report.write("=" * 70 + "\n\n")

        report.write(f"Target: {target}\n")
        report.write(
            f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        )
        report.write(
            f"Open Ports: {len(results)}\n\n"
        )

        report.write("OPEN SERVICES\n")
        report.write("-" * 70 + "\n")

        if not results:
            report.write("No open ports detected.\n")

        for result in results:
            report.write(f"Port: {result['port']}\n")
            report.write(f"Service: {result['service']}\n")
            report.write(f"Version: {result['version']}\n")
            report.write(f"Confidence: {result['confidence']}\n")
            report.write(f"Risk: {result['risk']}\n")
            report.write(f"Finding: {result['finding']}\n")
            report.write(
                f"Recommendation: {result['recommendation']}\n"
            )

            if result["vulnerability"]:
                vulnerability = result["vulnerability"]

                report.write("\nVULNERABILITY\n")
                report.write(f"CVE: {vulnerability['cve']}\n")
                report.write(
                    f"Severity: {vulnerability['severity']}\n"
                )
                report.write(
                    f"Description: {vulnerability['description']}\n"
                )

            report.write("-" * 70 + "\n")

        report.write("\nASSESSMENT SUMMARY\n")
        report.write("-" * 70 + "\n")

        confirmed_vulnerabilities = sum(
            1 for result in results
            if result["vulnerability"]
        )

        report.write(
            f"Confirmed vulnerability matches: "
            f"{confirmed_vulnerabilities}\n"
        )

        if confirmed_vulnerabilities == 0:
            report.write(
                "No confirmed version-specific vulnerabilities were "
                "identified from the available evidence.\n"
            )

        report.write("\nEND OF REPORT\n")

    return filename


if __name__ == "__main__":
    test_results = [
        {
            "port": 445,
            "service": "SMB",
            "version": "Unknown",
            "confidence": "LIMITED",
            "risk": "MEDIUM",
            "finding": "SMB service is exposed.",
            "recommendation": "Restrict SMB access to trusted systems.",
            "vulnerability": None
        }
    ]

    path = generate_report("127.0.0.1", test_results)

    print(f"Report generated: {path}")