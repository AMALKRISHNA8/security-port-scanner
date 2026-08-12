import socket


COMMON_SERVICES = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
}


def identify_service(port):
    return COMMON_SERVICES.get(port, "Unknown")


def get_service_banner(target, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)

        sock.connect((target, port))

        try:
            banner = sock.recv(1024).decode(errors="ignore").strip()
        except:
            banner = ""

        sock.close()

        return banner if banner else "No banner available"

    except:
        return "Unable to retrieve banner"


if __name__ == "__main__":
    target = input("Enter target IP address: ")
    port = int(input("Enter port number: "))

    service = identify_service(port)

    print(f"\nPort: {port}")
    print(f"Service: {service}")

    banner = get_service_banner(target, port)
    print(f"Banner: {banner}")