"""
Hybrid-encryption chat client.

Per message:
  1. Generate a fresh random AES-256 key and 12-byte nonce.
  2. Encrypt the text ONCE with AES-256-GCM (fast, any length, tamper-proof).
  3. Wrap the AES key separately for each recipient with RSA-OAEP (SHA-256).
  4. Sign (nonce + ciphertext + metadata) with RSA-PSS so recipients can verify the sender.

The sender name, recipient list and timestamp are bound into the GCM tag as
associated data (AAD), so a malicious server cannot relabel or redirect messages.

Usage:  python client.py [name] [host] [port]
Chat:   type to message everyone, "@bob hi" for private, /users, /quit
"""
import base64
import hashlib
import json
import os
import socket
import sys
import threading
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from protocol import recv_frame, send_frame

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
MAX_SKEW = 300  # seconds a message stays valid (replay window)

peers = {}  # name -> RSAPublicKey
peers_fp = {}  # name -> fingerprint
peers_lock = threading.Lock()
seen = {}  # nonce -> timestamp, to reject replays


def b64e(b):
    return base64.b64encode(b).decode()


def b64d(s):
    return base64.b64decode(s)


def fingerprint(pub):
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashlib.sha256(der).hexdigest()[:32]
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))


def make_aad(sender, recipients, ts):
    return json.dumps({"from": sender, "to": sorted(recipients), "ts": ts},
                      separators=(",", ":")).encode()


def seal(text, sender, priv, recipients):
    """recipients: {name: RSAPublicKey} -> frame to send."""
    ts = int(time.time())
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aad = make_aad(sender, recipients.keys(), ts)
    ct = AESGCM(aes_key).encrypt(nonce, text.encode("utf-8"), aad)
    wrapped = {n: b64e(pub.encrypt(aes_key, OAEP)) for n, pub in recipients.items()}
    sig = priv.sign(nonce + ct + aad, PSS, hashes.SHA256())
    return {"type": "msg", "to": sorted(recipients), "ts": ts, "nonce": b64e(nonce),
            "ct": b64e(ct), "keys": wrapped, "sig": b64e(sig)}


def unseal(frame, my_name, priv, sender_pub):
    """Returns plaintext or raises ValueError with a reason."""
    ts = frame["ts"]
    if abs(time.time() - ts) > MAX_SKEW:
        raise ValueError("message too old or clock skew")
    if my_name not in frame["to"]:
        raise ValueError("message not addressed to me")
    nonce, ct = b64d(frame["nonce"]), b64d(frame["ct"])
    if nonce in seen:
        raise ValueError("replayed message")
    aad = make_aad(frame["from"], frame["to"], ts)
    try:
        sender_pub.verify(b64d(frame["sig"]), nonce + ct + aad, PSS, hashes.SHA256())
    except InvalidSignature:
        raise ValueError("bad signature (sender not verified)")
    try:
        aes_key = priv.decrypt(b64d(frame["key"]), OAEP)
        plaintext = AESGCM(aes_key).decrypt(nonce, ct, aad)
    except (InvalidTag, ValueError):
        raise ValueError("decryption failed (tampered or wrong key)")
    now = time.time()
    seen[nonce] = ts
    for n in [n for n, t in seen.items() if now - t > MAX_SKEW]:
        del seen[n]
    return plaintext.decode("utf-8", "replace")


def receiver(conn, priv, my_name):
    try:
        while True:
            f = recv_frame(conn)
            kind = f.get("type")
            if kind == "roster":
                with peers_lock:
                    peers.clear()
                    peers_fp.clear()
                    for n, pem in f["users"].items():
                        if n != my_name:
                            pub = serialization.load_pem_public_key(pem.encode())
                            peers[n] = pub
                            peers_fp[n] = fingerprint(pub)
                print(f"\n* online: {', '.join(sorted(peers)) or 'nobody else'}")
            elif kind == "msg":
                with peers_lock:
                    sender_pub = peers.get(f["from"])
                try:
                    if sender_pub is None:
                        raise ValueError("unknown sender")
                    scope = " (private)" if len(f["to"]) == 1 and len(peers) > 1 else ""
                    print(f"\n[{f['from']}]{scope} {unseal(f, my_name, priv, sender_pub)}")
                except ValueError as e:
                    print(f"\n! rejected message from {f.get('from')}: {e}")
            elif kind == "error":
                print(f"\n! {f['text']}")
    except (ConnectionError, OSError):
        print("\nDisconnected from server.")
        os._exit(0)


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else input("Choose a name: ").strip()
    host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 5555

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    pem = pub.public_bytes(serialization.Encoding.PEM,
                           serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    print(f"Your key fingerprint: {fingerprint(pub)}")

    conn = socket.create_connection((host, port))
    send_frame(conn, {"type": "hello", "name": name, "pubkey": pem})
    threading.Thread(target=receiver, args=(conn, priv, name), daemon=True).start()
    print("Connected. Type a message, @name msg for private, /users, /quit.")

    try:
        while True:
            line = input("> ").strip()
            if not line:
                continue
            if line == "/quit":
                break
            if line == "/users":
                with peers_lock:
                    for n, fp in peers_fp.items():
                        print(f"  {n}: {fp}")
                continue
            with peers_lock:
                snapshot = dict(peers)
            if line.startswith("@"):
                target, _, text = line[1:].partition(" ")
                if target not in snapshot or not text:
                    print("Usage: @name message (user must be online)")
                    continue
                recipients, text = {target: snapshot[target]}, text
            else:
                if not snapshot:
                    print("Nobody else is online yet.")
                    continue
                recipients, text = snapshot, line
            send_frame(conn, seal(text, name, priv, recipients))
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    main()
