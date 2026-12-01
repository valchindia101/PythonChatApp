"""Length-prefixed JSON framing shared by the client and the server."""
import json
import struct

MAX_FRAME = 1_000_000  # refuse absurdly large frames


def send_frame(conn, obj):
    data = json.dumps(obj).encode("utf-8")
    conn.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def recv_frame(conn):
    (length,) = struct.unpack(">I", _recv_exact(conn, 4))
    if length > MAX_FRAME:
        raise ValueError("frame too large")
    return json.loads(_recv_exact(conn, length).decode("utf-8"))
