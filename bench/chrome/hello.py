import socket
import sys

port, count = int(sys.argv[1]), int(sys.argv[2])
server = socket.create_server(("127.0.0.1", port))
for _ in range(count):
    connection, _ = server.accept()
    connection.settimeout(3)
    data = b""
    try:
        while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
            part = connection.recv(65536)
            if not part:
                break
            data += part
    except TimeoutError:
        pass
    connection.close()
    print(data.hex(), flush=True)
