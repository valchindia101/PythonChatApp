# PythonChatApp
# RSA Secure Chat

A small end-to-end encrypted chat application written in Python. Clients talk
through a relay server that only ever sees ciphertext. Messages use hybrid
encryption (RSA + AES-GCM) and are digitally signed. It comes with a
command-line client and a Tkinter GUI client.

This is a learning project: it demonstrates the core ideas behind secure
messengers, but it is **not** a replacement for audited tools like Signal.
See [Limitations](#limitations).

## Features

- End-to-end encryption: the server never holds a private key
- Hybrid encryption: one AES-256-GCM ciphertext per message, with the AES key
  wrapped separately for each recipient using RSA-OAEP
- Sender authentication via RSA-PSS signatures
- Tamper protection: sender, recipient list and timestamp are bound into the
  AES-GCM tag, so a malicious server cannot relabel or redirect messages
- Replay protection (5-minute window plus nonce cache)
- Group chat and private `@user` messages
- Key fingerprints so users can verify each other out-of-band
- CLI client and Tkinter GUI client

## Project layout

| File | Purpose |
|------|---------|
| `server.py` | Relay server. Stores public keys, forwards ciphertext |
| `client.py` | Command-line client, also holds the shared crypto (`seal`, `unseal`, `fingerprint`) |
| `gui_client.py` | Tkinter GUI client (imports the crypto from `client.py`) |
| `protocol.py` | Length-prefixed JSON framing used by all three |
| `requirements.txt` | Python dependencies |

Keep all files in the same folder; the GUI and clients import from each other.

## Requirements

- Python 3.9 or newer
- The `cryptography` package
- Tkinter for the GUI (bundled with Python on Windows and macOS; on Debian or
  Ubuntu install it with `sudo apt install python3-tk`)

```
pip install -r requirements.txt
```

## Quick start

1. Start the server (one terminal):

   ```
   python server.py
   ```

   It listens on `0.0.0.0:5555`. Change `HOST` / `PORT` at the top of
   `server.py` if needed.

2. Start one or more clients, either way:

   **GUI**
   ```
   python gui_client.py
   ```
   Enter a name, the server address (`127.0.0.1` if it is on the same machine)
   and the port, then click Connect.

   **Command line**
   ```
   python client.py alice                    # localhost:5555
   python client.py alice 192.168.1.20 5555  # name, host, port
   ```

To try it on one machine, open two or three client windows with different names.

## Using the chat

### GUI

- The sidebar lists who is online. Select **Everyone** to broadcast, or a
  person to send them a private message.
- Selecting a person shows their key fingerprint under the chat log.
- Your own fingerprint is shown in the header. **Disconnect** returns you to
  the login screen.
- Colors: blue = your messages, green = others, purple = private, grey italics =
  system notices, red = errors and rejected messages.

### Command line

| Input | Action |
|-------|--------|
| `hello` | Send to everyone online |
| `@bob hello` | Private message to bob |
| `/users` | List online users with key fingerprints |
| `/quit` | Disconnect |

## Verifying who you are talking to

Public keys are distributed by the server, so a malicious server could swap in
its own key (a man-in-the-middle). To rule that out, compare fingerprints over a
different channel, such as in person or on a phone call:

- Each user sees their own fingerprint when they start (header in the GUI,
  startup line in the CLI).
- Everyone else sees that user's fingerprint in the sidebar (GUI) or via
  `/users` (CLI).

If the two values match, you have the right key. Fingerprints change every time
a client restarts, because a new keypair is generated each session.

## How it works

### Sending a message

1. Generate a fresh random AES-256 key and a 12-byte nonce.
2. Build the associated data (AAD): `{"from": sender, "to": [recipients], "ts": unix_time}`.
3. Encrypt the text once with AES-256-GCM using that key, nonce and AAD.
4. For each recipient, wrap the AES key with their RSA public key (RSA-OAEP, SHA-256).
5. Sign `nonce + ciphertext + AAD` with the sender's private key (RSA-PSS, SHA-256).
6. Send one frame to the server containing the ciphertext, signature and a map of
   recipient to wrapped key.

The server forwards each recipient the shared ciphertext plus only their own
wrapped key, and stamps the `from` field from the authenticated connection.

### Receiving a message

1. Reject it if the timestamp is more than 5 minutes off, if you are not in the
   recipient list, or if the nonce was already seen (replay).
2. Verify the sender's signature before doing anything else.
3. Unwrap the AES key with your private key, then decrypt with AES-GCM using the
   reconstructed AAD. Any change to sender, recipients, timestamp or ciphertext
   makes decryption fail.

### Parameters

| Item | Value |
|------|-------|
| RSA key size | 2048 bits, public exponent 65537 |
| Key wrapping | RSA-OAEP, MGF1 and hash SHA-256 |
| Signatures | RSA-PSS, SHA-256, salt length 32 |
| Message encryption | AES-256-GCM, random 12-byte nonce per message |
| Replay window | 300 seconds |
| Fingerprint | SHA-256 of the DER public key, first 32 hex characters |
| Max frame size | 1,000,000 bytes |

### Wire protocol

Every frame is a 4-byte big-endian length followed by UTF-8 JSON
(see `protocol.py`). Frame types: `hello` (client to server, name and public key
PEM), `roster` (server to clients, online users and public keys), `msg`, and
`error`.

## Limitations

- **Key trust:** keys come from the server and are trusted on first use. Verify
  fingerprints out-of-band, as described above.
- **No forward secrecy:** if someone steals a private key and has recorded
  traffic, they can read that session's messages. Fixing this needs ephemeral key
  exchange (for example ECDH with a ratchet, as Signal does).
- **Plain TCP transport:** message contents are encrypted, but metadata (who is
  online, who talks to whom, message sizes and timing) is visible to the server
  and to anyone watching the network. Wrapping the connection in TLS would hide
  it from network observers.
- **Names are not authenticated:** anyone can claim an unused name. The
  signature proves a message came from the key you were shown, not that the
  person is who they say they are.
- **Ephemeral identities:** keys live only in memory and a new pair is created
  on every launch. There is no message history and no offline delivery.
- **Clock dependence:** clients need roughly correct clocks (within 5 minutes)
  or messages will be rejected as too old.
- **Not audited:** do not use this to protect sensitive real-world communication.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `ModuleNotFoundError: cryptography` | `pip install -r requirements.txt` |
| `ModuleNotFoundError: tkinter` | Install Tkinter (`sudo apt install python3-tk` on Debian or Ubuntu) |
| "Connection failed" | Check that the server is running and the host and port are correct; open port 5555 in the firewall if connecting across machines |
| "Name invalid or already taken" | Choose a different name |
| "message too old or clock skew" | Sync the clocks on both machines |
| "Nobody else is online yet" | Start another client; messages need at least one recipient |

## Ideas for next steps

- Ephemeral session keys for forward secrecy
- TLS around the socket
- Trust-on-first-use key pinning, saved between sessions
- Persistent identity keys protected by a passphrase
- File transfer using the same hybrid scheme
