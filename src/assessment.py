from vulnerability_checker import check_vulnerability


def assess_service(port, service, version=None):
    result = {
        "port": port,
        "service": service,
        "version": version if version else "Unknown",
        "confidence": "LIMITED",
        "risk": "INFO",
        "finding": "",
        "recommendation": "",
        "vulnerability": None
    }

    if service == "SMB":
        result["risk"] = "MEDIUM"
        result["finding"] = "SMB service is exposed."
        result["recommendation"] = (
            "Verify that SMB access is required and restrict it "
            "to trusted systems or networks."
        )

    elif service == "Microsoft RPC":
        result["risk"] = "MEDIUM"
        result["finding"] = "Microsoft RPC service is exposed."
        result["recommendation"] = (
            "Verify that RPC exposure is required and restrict "
            "access using appropriate firewall controls."
        )

    else:
        result["finding"] = (
            "Service identified, but no specific assessment rule exists."
        )
        result["recommendation"] = "Perform manual security review."

    if version:
        result["confidence"] = "HIGH"

        vulnerability = check_vulnerability(service, version)

        if vulnerability:
            result["risk"] = vulnerability["severity"]
            result["vulnerability"] = vulnerability
            result["finding"] = (
                f"Known vulnerability found: {vulnerability['cve']}"
            )
            result["recommendation"] = vulnerability["recommendation"]

    else:
        result["finding"] += " Version information is unavailable."
        result["recommendation"] += (
            " Obtain reliable version information before performing "
            "version-specific vulnerability matching."
        )

    return result


if __name__ == "__main__":
    result = assess_service(
        port=80,
        service="Apache HTTP Server",
        version="2.4.49"
    )

    print("\nSecurity Assessment")
    print("=" * 50)
    print(f"Port: {result['port']}")
    print(f"Service: {result['service']}")
    print(f"Version: {result['version']}")
    print(f"Confidence: {result['confidence']}")
    print(f"Risk: {result['risk']}")
    print(f"Finding: {result['finding']}")
    print(f"Recommendation: {result['recommendation']}")

    if result["vulnerability"]:
        print("\nVulnerability Details")
        print("-" * 50)
        print(f"CVE: {result['vulnerability']['cve']}")
        print(f"Severity: {result['vulnerability']['severity']}")
        print(f"Description: {result['vulnerability']['description']}")