import socket


def get_hostname(target):
    try:
        return socket.gethostbyaddr(target)[0]
    except socket.herror:
        return "Unknown"


def get_banner(target, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)

        sock.connect((target, port))

        try:
            banner = sock.recv(1024).decode(errors="ignore").strip()
        except socket.timeout:
            banner = ""

        sock.close()

        if banner:
            return banner

        return "No banner provided by service"

    except (socket.timeout, ConnectionRefusedError, OSError):
        return "Unable to retrieve banner"


def collect_evidence(target, port, service):
    return {
        "target": target,
        "hostname": get_hostname(target),
        "port": port,
        "service": service,
        "banner": get_banner(target, port)
    }


if __name__ == "__main__":
    target = input("Enter target IP address: ")
    port = int(input("Enter port number: "))
    service = input("Enter service name: ")

    evidence = collect_evidence(target, port, service)

    print("\nService Evidence")
    print("-" * 40)
    print(f"Target: {evidence['target']}")
    print(f"Hostname: {evidence['hostname']}")
    print(f"Port: {evidence['port']}")
    print(f"Service: {evidence['service']}")
    print(f"Banner: {evidence['banner']}")