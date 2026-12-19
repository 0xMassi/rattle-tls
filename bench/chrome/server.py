import argparse
import socket
import ssl
import time

parser = argparse.ArgumentParser()
parser.add_argument("port", type=int)
parser.add_argument("count", type=int)
parser.add_argument("certificate")
parser.add_argument("key")
parser.add_argument("--curve")
parser.add_argument("--redirect")
parser.add_argument("--http1", action="store_true")
arguments = parser.parse_args()

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(arguments.certificate, arguments.key)
context.set_alpn_protocols(["http/1.1"] if arguments.http1 else ["h2", "http/1.1"])
if arguments.curve:
    context.set_ecdh_curve(arguments.curve)


def text(value):
    return bytes([len(value)]) + value.encode()


def redirect(location):
    if arguments.http1:
        return (
            f"HTTP/1.1 302 Found\r\nLocation: {location}\r\nSet-Cookie: first=1\r\n"
            "Set-Cookie: second=two\r\nContent-Length: 0\r\n\r\n"
        ).encode()
    block = b"\x08" + text("302") + b"\x0f\x1f" + text(location)
    for cookie in ("first=1", "second=two"):
        block += b"\x0f\x28" + text(cookie)
    return len(block).to_bytes(3, "big") + b"\x01\x05\x00\x00\x00\x01" + block


server = socket.create_server(("127.0.0.1", arguments.port))
done = 0
while done < arguments.count:
    raw, _ = server.accept()
    try:
        connection = context.wrap_socket(raw, server_side=True)
    except (ssl.SSLError, OSError):
        continue
    suite = connection.cipher()[0]
    if not arguments.http1:
        connection.sendall(bytes.fromhex("000000040000000000"))
    connection.settimeout(1)
    data = b""
    end = time.time() + 1
    answered = False
    try:
        while time.time() < end:
            part = connection.recv(65536)
            if not part:
                break
            data += part
            if arguments.redirect and not answered:
                connection.sendall(redirect(arguments.redirect))
                answered = True
    except (TimeoutError, ssl.SSLError, OSError):
        pass
    connection.close()
    if data:
        done += 1
        print(suite, data.hex(), flush=True)
