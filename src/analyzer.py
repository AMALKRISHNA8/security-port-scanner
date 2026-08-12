RISK_RULES = {
    "FTP": {
        "risk": "MEDIUM",
        "finding": "FTP service detected.",
        "recommendation": "Verify whether FTP is required and consider secure alternatives such as SFTP."
    },
    "Telnet": {
        "risk": "HIGH",
        "finding": "Telnet service detected.",
        "recommendation": "Avoid Telnet where possible because it does not provide secure encrypted communication."
    },
    "HTTP": {
        "risk": "LOW",
        "finding": "HTTP service detected.",
        "recommendation": "Verify whether HTTPS should be used instead of unencrypted HTTP."
    },
    "SMB": {
        "risk": "MEDIUM",
        "finding": "SMB service detected.",
        "recommendation": "Verify that SMB exposure is necessary and restrict access to trusted networks."
    },
    "Microsoft RPC": {
        "risk": "MEDIUM",
        "finding": "Microsoft RPC service detected.",
        "recommendation": "Verify that RPC exposure is required and restrict access using appropriate firewall rules."
    },
}


def analyze_service(port, service):
    if service in RISK_RULES:
        rule = RISK_RULES[service]

        return {
            "port": port,
            "service": service,
            "risk": rule["risk"],
            "finding": rule["finding"],
            "recommendation": rule["recommendation"],
        }

    return {
        "port": port,
        "service": service,
        "risk": "INFO",
        "finding": "No specific rule available for this service.",
        "recommendation": "Review the service manually.",
    }


if __name__ == "__main__":
    result = analyze_service(445, "SMB")

    print("\nSecurity Assessment")
    print("-" * 40)
    print(f"Port: {result['port']}")
    print(f"Service: {result['service']}")
    print(f"Risk: {result['risk']}")
    print(f"Finding: {result['finding']}")
    print(f"Recommendation: {result['recommendation']}")