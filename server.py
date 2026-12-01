"""
Hybrid-encryption chat relay.

The server stores only PUBLIC keys. For each message it receives one AES-GCM
ciphertext plus one RSA-wrapped AES key per recipient, and forwards each
recipient only their own wrapped key. It cannot decrypt anything.
"""
import socket
import threading

from protocol import recv_frame, send_frame

HOST, PORT = "0.0.0.0", 5555

clients = {}  # name -> (conn, public_key_pem)
clients_lock = threading.Lock()
send_lock = threading.Lock()


def safe_send(conn, obj):
    with send_lock:
        try:
            send_frame(conn, obj)
        except OSError:
            pass


def broadcast_roster():
    with clients_lock:
        roster = {n: pem for n, (_, pem) in clients.items()}
        conns = [c for c, _ in clients.values()]
    for c in conns:
        safe_send(c, {"type": "roster", "users": roster})


def handle(conn, addr):
    name = None
    try:
        hello = recv_frame(conn)
        name = str(hello.get("name", "")).strip()[:20]
        pem = hello.get("pubkey", "")
        with clients_lock:
            if not name or not pem or name in clients:
                safe_send(conn, {"type": "error", "text": "Name invalid or already taken."})
                name = None
                return
            clients[name] = (conn, pem)
        print(f"[+] {name} joined from {addr[0]}")
        broadcast_roster()

        while True:
            f = recv_frame(conn)
            if f.get("type") != "msg" or not isinstance(f.get("keys"), dict):
                continue
            for recipient, wrapped_key in f["keys"].items():
                with clients_lock:
                    entry = clients.get(recipient)
                if entry is None:
                    safe_send(conn, {"type": "error", "text": f"{recipient} is not online."})
                    continue
                safe_send(entry[0], {
                    "type": "msg",
                    "from": name,  # set by the server from the connection
                    "to": f["to"],
                    "ts": f["ts"],
                    "nonce": f["nonce"],
                    "ct": f["ct"],
                    "key": wrapped_key,  # only this recipient's wrapped key
                    "sig": f["sig"],
                })
    except (ConnectionError, ValueError, OSError, KeyError):
        pass
    finally:
        if name:
            with clients_lock:
                clients.pop(name, None)
            print(f"[-] {name} left")
            broadcast_roster()
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen()
    print(f"Hybrid chat server listening on {HOST}:{PORT}")
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
