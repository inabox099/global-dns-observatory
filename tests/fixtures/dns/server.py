import socketserver
import struct
import threading
from collections.abc import Callable

import dns.message


class FixtureDNS:
    def __init__(self, respond: Callable[[dns.message.Message, str], dns.message.Message | None]) -> None:
        self.requests: list[tuple[dns.message.Message, str]] = []
        owner = self

        class UDP(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                wire, sock = self.request
                query = dns.message.from_wire(wire)
                owner.requests.append((query, "udp"))
                answer = respond(query, "udp")
                if answer is not None:
                    sock.sendto(answer.to_wire(), self.client_address)

        class TCP(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                size = struct.unpack("!H", self.request.recv(2))[0]
                wire = b""
                while len(wire) < size:
                    chunk = self.request.recv(size - len(wire))
                    if not chunk:
                        return
                    wire += chunk
                query = dns.message.from_wire(wire)
                owner.requests.append((query, "tcp"))
                answer = respond(query, "tcp")
                if answer is not None:
                    wire = answer.to_wire()
                    self.request.sendall(struct.pack("!H", len(wire)) + wire)

        self.udp = socketserver.ThreadingUDPServer(("127.0.0.1", 0), UDP)
        self.tcp = socketserver.ThreadingTCPServer(self.udp.server_address, TCP)
        self.threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (self.udp, self.tcp)]

    def __enter__(self) -> "FixtureDNS":
        for thread in self.threads:
            thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        for server in (self.udp, self.tcp):
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join()
