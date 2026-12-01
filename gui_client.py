"""
Tkinter GUI for the hybrid-encryption chat (RSA-OAEP + AES-256-GCM).

Reuses seal/unseal/fingerprint from client.py, so the crypto is identical.
Run the server first (python server.py), then:  python gui_client.py

Select "Everyone" in the sidebar to broadcast, or a person for a private message.
Network reads happen in a background thread; the GUI is only touched from the
main thread (events travel through a queue).
"""
import queue
import socket
import threading
import time
import tkinter as tk
from tkinter import messagebox, scrolledtext

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import client as core
from protocol import recv_frame, send_frame

EVERYONE = "Everyone"


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("RSA Secure Chat")
        self.geometry("820x540")
        self.minsize(640, 420)
        self.events = queue.Queue()
        self.conn = None
        self.gen = 0  # connection generation; stale events are ignored
        self.priv = None
        self.name = None
        self.joined = False
        self.peers = {}
        self.peers_fp = {}
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.build_login()
        self.after(100, self.poll)

    # ---------- login screen ----------
    def build_login(self):
        self.login = tk.Frame(self, padx=30, pady=30)
        self.login.pack(expand=True)
        tk.Label(self.login, text="RSA Secure Chat", font=("TkDefaultFont", 18, "bold")).grid(
            row=0, column=0, columnspan=2, pady=(0, 15))
        self.name_var = tk.StringVar()
        self.host_var = tk.StringVar(value="127.0.0.1")
        self.port_var = tk.StringVar(value="5555")
        for i, (label, var) in enumerate(
                [("Name", self.name_var), ("Server", self.host_var), ("Port", self.port_var)], start=1):
            tk.Label(self.login, text=label).grid(row=i, column=0, sticky="e", padx=5, pady=4)
            entry = tk.Entry(self.login, textvariable=var, width=24)
            entry.grid(row=i, column=1, pady=4)
            entry.bind("<Return>", lambda e: self.connect())
            if i == 1:
                entry.focus_set()
        tk.Button(self.login, text="Connect", width=14, command=self.connect).grid(
            row=4, column=0, columnspan=2, pady=(15, 0))

    def connect(self):
        name = self.name_var.get().strip()[:20]
        if not name:
            messagebox.showerror("Name needed", "Please enter a name.")
            return
        try:
            port = int(self.port_var.get())
        except ValueError:
            messagebox.showerror("Bad port", "Port must be a number.")
            return
        try:
            self.priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pub = self.priv.public_key()
            pem = pub.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()
            conn = socket.create_connection((self.host_var.get().strip(), port), timeout=5)
            conn.settimeout(None)
            send_frame(conn, {"type": "hello", "name": name, "pubkey": pem})
        except OSError as e:
            messagebox.showerror("Connection failed", str(e))
            return
        self.conn, self.name, self.joined = conn, name, False
        self.my_fp = core.fingerprint(pub)
        self.gen += 1
        threading.Thread(target=self.reader, args=(conn, self.gen), daemon=True).start()
        self.login.destroy()
        self.build_chat()

    # ---------- chat screen ----------
    def build_chat(self):
        self.chat = tk.Frame(self)
        self.chat.pack(fill="both", expand=True)

        header = tk.Frame(self.chat, padx=8, pady=6)
        header.pack(fill="x")
        tk.Label(header, text=f"You: {self.name}", font=("TkDefaultFont", 10, "bold")).pack(side="left")
        tk.Label(header, text=f"   your key fingerprint: {self.my_fp}", fg="gray40").pack(side="left")
        tk.Button(header, text="Disconnect", command=self.reset_to_login).pack(side="right")

        body = tk.Frame(self.chat)
        body.pack(fill="both", expand=True, padx=8)

        side = tk.Frame(body)
        side.pack(side="left", fill="y", padx=(0, 8))
        tk.Label(side, text="Send to", anchor="w").pack(fill="x")
        self.listbox = tk.Listbox(side, width=18, exportselection=False, activestyle="none")
        self.listbox.pack(fill="y", expand=True)
        self.listbox.bind("<<ListboxSelect>>", lambda e: self.on_select())

        self.log = scrolledtext.ScrolledText(body, state="disabled", wrap="word", height=10)
        self.log.pack(side="left", fill="both", expand=True)
        self.log.tag_config("me", foreground="#1a5fb4")
        self.log.tag_config("them", foreground="#26a269")
        self.log.tag_config("private", foreground="#9141ac")
        self.log.tag_config("system", foreground="gray50", font=("TkDefaultFont", 9, "italic"))
        self.log.tag_config("error", foreground="#c01c28")

        self.info = tk.Label(self.chat, text="", anchor="w", fg="gray40", padx=8)
        self.info.pack(fill="x", pady=(4, 0))

        bottom = tk.Frame(self.chat, padx=8, pady=8)
        bottom.pack(fill="x")
        self.msg_var = tk.StringVar()
        self.entry = tk.Entry(bottom, textvariable=self.msg_var)
        self.entry.pack(side="left", fill="x", expand=True)
        self.entry.bind("<Return>", lambda e: self.send())
        self.entry.focus_set()
        tk.Button(bottom, text="Send", width=8, command=self.send).pack(side="left", padx=(8, 0))

        self.refresh_list()
        self.say("Connected. Messages are end-to-end encrypted; the server only relays ciphertext.", "system")

    def say(self, text, tag="system"):
        stamp = time.strftime("%H:%M")
        self.log.config(state="normal")
        self.log.insert("end", f"{stamp}  {text}\n", tag)
        self.log.config(state="disabled")
        self.log.see("end")

    def selected(self):
        sel = self.listbox.curselection()
        return self.listbox.get(sel[0]) if sel else EVERYONE

    def on_select(self):
        target = self.selected()
        if target == EVERYONE:
            self.info.config(text="Sending to everyone online.")
        else:
            self.info.config(text=f"Private to {target}. Their key fingerprint: "
                                  f"{self.peers_fp.get(target, '?')}")

    def refresh_list(self):
        keep = self.selected() if self.listbox.size() else EVERYONE
        self.listbox.delete(0, "end")
        names = [EVERYONE] + sorted(self.peers)
        for n in names:
            self.listbox.insert("end", n)
        self.listbox.selection_set(names.index(keep) if keep in names else 0)
        self.on_select()

    # ---------- networking ----------
    def reader(self, conn, gen):
        try:
            while True:
                self.events.put((gen, recv_frame(conn)))
        except (ConnectionError, OSError, ValueError):
            self.events.put((gen, {"type": "_closed"}))

    def poll(self):
        try:
            while True:
                gen, frame = self.events.get_nowait()
                if gen == self.gen:
                    self.handle(frame)
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def handle(self, f):
        kind = f.get("type")
        if kind == "roster":
            self.joined = True
            old = set(self.peers)
            self.peers.clear()
            self.peers_fp.clear()
            for n, pem in f["users"].items():
                if n != self.name:
                    pub = serialization.load_pem_public_key(pem.encode())
                    self.peers[n] = pub
                    self.peers_fp[n] = core.fingerprint(pub)
            for n in sorted(set(self.peers) - old):
                self.say(f"* {n} is online", "system")
            for n in sorted(old - set(self.peers)):
                self.say(f"* {n} left", "system")
            self.refresh_list()
        elif kind == "msg":
            sender = f["from"]
            try:
                pub = self.peers.get(sender)
                if pub is None:
                    raise ValueError("unknown sender")
                text = core.unseal(f, self.name, self.priv, pub)
            except ValueError as e:
                self.say(f"! rejected message from {sender}: {e}", "error")
                return
            if len(f["to"]) == 1 and len(self.peers) > 1:
                self.say(f"{sender} (private): {text}", "private")
            else:
                self.say(f"{sender}: {text}", "them")
        elif kind == "error":
            if not self.joined:
                messagebox.showerror("Cannot join", f["text"])
                self.reset_to_login()
            else:
                self.say(f"! {f['text']}", "error")
        elif kind == "_closed":
            if not self.joined:
                self.reset_to_login()
            else:
                self.say("! Disconnected from server.", "error")
                self.entry.config(state="disabled")

    def send(self):
        text = self.msg_var.get().strip()
        if not text or self.conn is None:
            return
        target = self.selected()
        if target == EVERYONE:
            recipients = dict(self.peers)
            if not recipients:
                self.say("Nobody else is online yet.", "system")
                return
            label = "you"
            tag = "me"
        else:
            if target not in self.peers:
                self.say(f"! {target} is no longer online.", "error")
                return
            recipients = {target: self.peers[target]}
            label = f"you → {target} (private)"
            tag = "private"
        try:
            send_frame(self.conn, core.seal(text, self.name, self.priv, recipients))
        except OSError:
            self.say("! Could not send: connection lost.", "error")
            return
        self.say(f"{label}: {text}", tag)
        self.msg_var.set("")

    # ---------- teardown ----------
    def reset_to_login(self):
        self.gen += 1  # ignore any late events from the old connection
        if self.conn:
            try:
                self.conn.close()
            except OSError:
                pass
            self.conn = None
        self.peers.clear()
        self.peers_fp.clear()
        if hasattr(self, "chat") and self.chat.winfo_exists():
            self.chat.destroy()
        self.build_login()

    def on_close(self):
        if self.conn:
            try:
                self.conn.close()
            except OSError:
                pass
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
