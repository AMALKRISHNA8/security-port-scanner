import socket


def detect_http_version(target, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)

        sock.connect((target, port))

        request = (
            "HEAD / HTTP/1.1\r\n"
            f"Host: {target}\r\n"
            "Connection: close\r\n"
            "\r\n"
        )

        sock.sendall(request.encode())

        response = sock.recv(4096).decode(errors="ignore")

        sock.close()

        headers = response.split("\r\n")

        server_header = "Server header not provided"

        for header in headers:
            if header.lower().startswith("server:"):
                server_header = header
                break

        return server_header

    except (socket.timeout, ConnectionRefusedError, OSError) as error:
        return f"Unable to detect HTTP information: {error}"


if __name__ == "__main__":
    target = input("Enter target IP address: ")
    port = int(input("Enter HTTP port: "))

    result = detect_http_version(target, port)

    print("\nHTTP Service Evidence")
    print("-" * 40)
    print(f"Target: {target}")
    print(f"Port: {port}")
    print(f"Server information: {result}")