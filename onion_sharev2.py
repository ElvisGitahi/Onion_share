#!/usr/bin/env python3
"""
Ghost Pipe v2 - anonymous text/file chat over Tor hidden services.

Setup (Termux):
    pkg install tor python python-cryptography
    pip uninstall socks
    pip install PySocks stem

Run:
    python onion_share.py

No torrc editing is needed: this script starts its own Tor (SOCKS 9250,
control 9251) and creates hidden services on the fly.

Everything is stored in ~/.onion_chat (chats, onion keys, received files).
"""

import base64
import getpass
import json
import os
import queue
import re
import signal
import socket
import struct
import sys
import threading
import time
import uuid
from datetime import datetime

import socks
import stem.process
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from stem.control import Controller

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
BASE = os.path.expanduser("~/.onion_chat")
CONTACT_DIR = os.path.join(BASE, "contacts")
RECV_DIR = os.path.join(BASE, "received")
TOR_DIR = os.path.join(BASE, "tor_data")
VAULT_META = os.path.join(BASE, "vault.json")

SOCKS_PORT = 9250          # chosen to avoid clashing with a normal Tor on 9050
CONTROL_PORT = 9251
MAX_FILE = 20 * 1024 * 1024    # largest file you can send
MAX_FRAME = 40 * 1024 * 1024   # largest frame we accept from anyone
CONNECT_TIMEOUT = 60
ACK_TIMEOUT = 90
ROTATE_INTERVAL = 3600     # also rotate every N seconds while connected (0 = off)

ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")


# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------
def now():
    return int(time.time())


def fmt_ts(ts):
    return datetime.fromtimestamp(ts).strftime("%m-%d %H:%M")


def out(msg):
    """Print an asynchronous message and redraw the input prompt."""
    print(f"\r{msg}\n> ", end="", flush=True)


def safe_name(name):
    name = os.path.basename(str(name or "file"))
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".")
    return name[:100] or "file"


def unique_path(path):
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{base}_{i}{ext}"):
        i += 1
    return f"{base}_{i}{ext}"


def send_frame(sock, data):
    """4-byte big-endian length prefix, then the data."""
    sock.sendall(struct.pack("!I", len(data)))
    sock.sendall(data)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock):
    raw = recv_exact(sock, 4)
    if raw is None:
        return None
    (n,) = struct.unpack("!I", raw)
    if n == 0 or n > MAX_FRAME:
        raise ValueError("bad frame size")
    return recv_exact(sock, n)


def cipher_from_secret(secret):
    """Derive the Fernet cipher from the (random, high-entropy) shared passphrase."""
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"ghost-pipe-v2"
    ).derive(secret.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def new_contact(name, role, secret, peer_onion):
    return {
        "id": uuid.uuid4().hex[:12],
        "name": name,
        "role": role,                  # "H" = host, "J" = joiner
        "secret": secret,
        "peer_onion": peer_onion,      # peer's current address
        "my_key": None,
        "my_onion": None,              # my current address
        "next_key": None,              # pending (rotation) address of mine
        "next_onion": None,
        "peer_next": None,             # peer's pending address
        "rotate_acked": False,
        "sent_switch": False,
        "got_switch": False,
        "epoch": 0,                    # +1 every completed rotation
        "last_rotation": 0,
        "created": now(),
        "last_active": now(),
        "seen": [],                    # recent message ids (replay/duplicate guard)
        "history": [],
    }


# ----------------------------------------------------------------------------
# Persistent storage (optionally encrypted with a vault password)
# ----------------------------------------------------------------------------
class Store:
    def __init__(self):
        for d in (BASE, CONTACT_DIR, RECV_DIR, TOR_DIR):
            os.makedirs(d, mode=0o700, exist_ok=True)
        self.fernet = None

    @staticmethod
    def _cipher_from_password(password, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000
        )
        return Fernet(base64.urlsafe_b64encode(kdf.derive(password.encode())))

    @staticmethod
    def _write(path, data):
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)

    def unlock(self):
        if os.path.exists(VAULT_META):
            with open(VAULT_META, "r") as fh:
                meta = json.load(fh)
            if not meta.get("encrypted"):
                return
            salt = base64.b64decode(meta["salt"])
            for _ in range(3):
                pw = getpass.getpass("Vault password: ")
                cipher = self._cipher_from_password(pw, salt)
                try:
                    cipher.decrypt(meta["check"].encode())
                    self.fernet = cipher
                    return
                except InvalidToken:
                    print("Wrong password.")
            sys.exit(1)

        print("First run. Saved chats hold your message history and onion keys.")
        pw = getpass.getpass(
            "Set a vault password to encrypt them (blank = store unencrypted): "
        )
        if pw:
            if getpass.getpass("Repeat password: ") != pw:
                print("Passwords do not match.")
                sys.exit(1)
            salt = os.urandom(16)
            cipher = self._cipher_from_password(pw, salt)
            meta = {
                "encrypted": True,
                "salt": base64.b64encode(salt).decode(),
                "check": cipher.encrypt(b"ok").decode(),
            }
            self.fernet = cipher
        else:
            meta = {"encrypted": False}
        self._write(VAULT_META, json.dumps(meta).encode())

    def _path(self, cid):
        return os.path.join(CONTACT_DIR, f"{cid}.json")

    def save_contact(self, c):
        data = json.dumps(c).encode()
        if self.fernet:
            data = self.fernet.encrypt(data)
        self._write(self._path(c["id"]), data)

    def list_contacts(self):
        result = []
        for fn in os.listdir(CONTACT_DIR):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(CONTACT_DIR, fn), "rb") as fh:
                    data = fh.read()
                if self.fernet:
                    data = self.fernet.decrypt(data)
                result.append(json.loads(data))
            except Exception:
                continue
        result.sort(key=lambda x: x.get("last_active", 0), reverse=True)
        return result

    def delete_contact(self, cid):
        try:
            os.remove(self._path(cid))
        except OSError:
            pass


# ----------------------------------------------------------------------------
# Tor
# ----------------------------------------------------------------------------
def start_tor():
    try:
        ctl = Controller.from_port(port=CONTROL_PORT)
        ctl.authenticate()
        print("[*] Using the Tor instance that is already running.")
        return ctl
    except Exception:
        pass

    print("[*] Starting Tor (the first start can take a minute)...")

    def on_line(line):
        if "Bootstrapped" in line:
            print("    " + line[line.find("Bootstrapped"):])

    try:
        stem.process.launch_tor_with_config(
            config={
                "SocksPort": str(SOCKS_PORT),
                "ControlPort": str(CONTROL_PORT),
                "CookieAuthentication": "1",
                "DataDirectory": TOR_DIR,
            },
            init_msg_handler=on_line,
            take_ownership=True,
            timeout=300,
        )
    except OSError as e:
        print(f"[!] Could not start Tor: {e}")
        print("    Install it with:  pkg install tor")
        sys.exit(1)

    ctl = Controller.from_port(port=CONTROL_PORT)
    ctl.authenticate()
    return ctl


# ----------------------------------------------------------------------------
# One chat session with one contact
# ----------------------------------------------------------------------------
class Session:
    def __init__(self, store, ctl, contact):
        self.store = store
        self.ctl = ctl
        self.c = contact
        self.role = contact["role"]
        self.fernet = cipher_from_secret(contact["secret"])
        self.lock = threading.RLock()
        self.running = True
        self.connected = False
        self.want_rotate = False
        self.outbox = queue.Queue()
        self.slots = threading.BoundedSemaphore(8)
        self.srv = None
        self.port = None
        self.recv_dir = os.path.join(RECV_DIR, contact["id"])

    # ---- persistence ------------------------------------------------------
    def save(self):
        with self.lock:
            self.c["last_active"] = now()
            self.store.save_contact(self.c)

    def _log(self, direction, text):
        entry = {"ts": now(), "dir": direction, "text": text}
        if direction == "out":
            entry["delivered"] = None
        with self.lock:
            self.c["history"].append(entry)
        self.save()
        return entry

    # ---- crypto framing ---------------------------------------------------
    def seal(self, header, body=b""):
        hj = json.dumps(header).encode()
        return self.fernet.encrypt(struct.pack("!I", len(hj)) + hj + body)

    def unseal(self, token):
        plain = self.fernet.decrypt(token)
        if len(plain) < 4:
            raise ValueError("short payload")
        (hl,) = struct.unpack("!I", plain[:4])
        if hl > len(plain) - 4:
            raise ValueError("bad header length")
        return json.loads(plain[4:4 + hl]), plain[4 + hl:]

    # ---- onion services ---------------------------------------------------
    def _start_service(self, key, known_onion):
        if key:
            ktype, kcontent = key.split(":", 1)
        else:
            ktype, kcontent = "NEW", "ED25519-V3"
        try:
            r = self.ctl.create_ephemeral_hidden_service(
                {80: self.port},
                key_type=ktype,
                key_content=kcontent,
                await_publication=False,
            )
        except Exception as e:
            if key and known_onion and "collision" in str(e).lower():
                return known_onion, key
            raise
        onion = r.service_id + ".onion"
        if r.private_key:
            key = f"{r.private_key_type}:{r.private_key}"
        return onion, key

    def _stop_service(self, onion):
        try:
            self.ctl.remove_ephemeral_hidden_service(onion.replace(".onion", ""))
        except Exception:
            pass

    # ---- lifecycle --------------------------------------------------------
    def start(self):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()

        c = self.c
        print("[*] Bringing up your onion service...")
        onion, key = self._start_service(c["my_key"], c["my_onion"])
        with self.lock:
            c["my_onion"], c["my_key"] = onion, key
        if c["next_key"]:  # a rotation was interrupted: keep the pending address alive
            self._start_service(c["next_key"], c["next_onion"])
        self.save()

        for target in (self._connector, self._rotation_loop, self._outbox_worker):
            threading.Thread(target=target, daemon=True).start()

    def shutdown(self):
        self.running = False
        self.outbox.put(None)
        try:
            self.save()
        except Exception:
            pass
        try:
            self.srv.close()
        except Exception:
            pass
        try:
            self.ctl.close()  # ephemeral onion services disappear with the controller
        except Exception:
            pass

    # ---- receiving --------------------------------------------------------
    def _accept_loop(self):
        while self.running:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                break
            if not self.slots.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            with conn:
                conn.settimeout(60)
                frame = recv_frame(conn)
                if frame is None:
                    return
                try:
                    h, body = self.unseal(frame)
                except InvalidToken:
                    return  # wrong passphrase / garbage: stay silent
                if h.get("v") != 1 or h.get("role") == self.role:
                    return
                mid = h.get("id")
                if not isinstance(mid, str):
                    return
                with self.lock:
                    dup = mid in self.c["seen"]
                if not dup:
                    self._dispatch(h, body)
                    with self.lock:
                        self.c["seen"].append(mid)
                        del self.c["seen"][:-500]
                    self.save()
                ack = {
                    "v": 1, "type": "ack", "id": mid,
                    "role": self.role, "epoch": self.c["epoch"],
                }
                send_frame(conn, self.seal(ack))
        except Exception as e:
            out(f"[!] Receive error: {e}")
        finally:
            self.slots.release()

    def _mark_connected(self):
        with self.lock:
            if self.connected:
                return
            self.connected = True
            self.want_rotate = True
        out("[+] Connected to peer.")

    def _dispatch(self, h, body):
        c = self.c
        t = h.get("type")
        pe = h.get("epoch")
        if not isinstance(pe, int):
            pe = 0
        with self.lock:
            if pe > c["epoch"]:
                self._peer_ahead()
        self._mark_connected()

        if t == "hello":
            self._on_hello(h)
        elif t == "text":
            text = body.decode("utf-8", "replace")
            self._log("in", text)
            out(f"[{c['name']}] {text}")
        elif t == "file":
            self._on_file(h, body)
        elif t == "rotate":
            self._on_rotate(h, pe)
        elif t == "switch":
            self._on_switch(h, pe)

    def _on_hello(self, h):
        onion = h.get("onion")
        with self.lock:
            if (not self.c["peer_onion"] and isinstance(onion, str)
                    and ONION_RE.match(onion)):
                self.c["peer_onion"] = onion
                out("[+] Your peer joined the chat.")

    def _on_file(self, h, body):
        name = safe_name(h.get("name"))
        os.makedirs(self.recv_dir, mode=0o700, exist_ok=True)
        path = unique_path(os.path.join(self.recv_dir, name))
        with open(path, "wb") as fh:
            fh.write(body)
        self._log("in", f"[file received] {os.path.basename(path)} "
                        f"({len(body)} bytes) -> {path}")
        out(f"[+] File received: {path} ({len(body)} bytes)")

    # ---- rotation protocol ------------------------------------------------
    def _on_rotate(self, h, pe):
        nxt = h.get("next")
        if pe != self.c["epoch"] or not (isinstance(nxt, str) and ONION_RE.match(nxt)):
            return
        with self.lock:
            if self.c["peer_next"] != nxt:
                self.c["peer_next"] = nxt
                self.c["sent_switch"] = False
            self.want_rotate = True

    def _on_switch(self, h, pe):
        with self.lock:
            c = self.c
            if (pe != c["epoch"] or not c["next_onion"]
                    or h.get("to") != c["next_onion"]):
                return
            c["got_switch"] = True
        self._maybe_commit()

    def _peer_ahead(self):
        """Peer is one rotation ahead of us, so it has already switched."""
        c = self.c
        if c["next_onion"] and c["peer_next"]:
            c["sent_switch"] = True
            out("[*] Peer already switched addresses; catching up.")
            self._commit()
        else:
            out("[!] Out of sync with peer (they rotated and we lost state).")

    def _maybe_commit(self):
        with self.lock:
            c = self.c
            if (c["next_onion"] and c["peer_next"]
                    and c["sent_switch"] and c["got_switch"]):
                self._commit()

    def _commit(self):
        with self.lock:
            c = self.c
            old = c["my_onion"]
            c["my_key"], c["my_onion"] = c["next_key"], c["next_onion"]
            c["peer_onion"] = c["peer_next"]
            c["next_key"] = c["next_onion"] = c["peer_next"] = None
            c["rotate_acked"] = c["sent_switch"] = c["got_switch"] = False
            c["epoch"] += 1
            c["last_rotation"] = now()
            self.save()
        # Old address stays up briefly so in-flight messages are not lost.
        timer = threading.Timer(30, self._stop_service, args=(old,))
        timer.daemon = True
        timer.start()
        out("[+] Reconnected on new onion addresses; old ones retired.")

    def _rotation_loop(self):
        while self.running:
            time.sleep(3)
            try:
                self._rotation_step()
            except Exception as e:
                out(f"[!] Rotation error: {e}")

    def _rotation_step(self):
        c = self.c
        if not self.connected or not c["peer_onion"]:
            return

        with self.lock:
            pending = bool(c["next_onion"])
            if (not pending and ROTATE_INTERVAL
                    and now() - c["last_rotation"] > ROTATE_INTERVAL):
                self.want_rotate = True
            need_create = self.want_rotate and not pending
            if pending:
                self.want_rotate = False

        # 1. create a fresh onion service in the background
        if need_create:
            onion, key = self._start_service(None, None)
            with self.lock:
                c["next_key"], c["next_onion"] = key, onion
                c["rotate_acked"] = c["sent_switch"] = c["got_switch"] = False
                self.want_rotate = False
            self.save()
            out("[*] New onion address created; exchanging with peer...")

        with self.lock:
            nxt = c["next_onion"]
            acked = c["rotate_acked"]
            peer_next = c["peer_next"]
            sent = c["sent_switch"]
        if not nxt:
            return

        # 2. tell the peer our new address (they do the same towards us)
        if not acked and self._send("rotate", {"next": nxt}, attempts=1):
            with self.lock:
                c["rotate_acked"] = True
            self.save()

        # 3. open a brand-new connection to the peer's new address
        if peer_next and not sent:
            if self._send("switch", {}, targets=[peer_next], attempts=1):
                with self.lock:
                    c["sent_switch"] = True
                self.save()

        # 4. switch once both directions are proven
        self._maybe_commit()

    # ---- sending ----------------------------------------------------------
    def _try(self, target, htype, fields, body, mid):
        try:
            hdr = {
                "v": 1, "id": mid, "type": htype, "role": self.role,
                "epoch": self.c["epoch"], "to": target,
            }
            hdr.update(fields)
            token = self.seal(hdr, body)
            with socks.socksocket() as s:
                s.set_proxy(socks.SOCKS5, "127.0.0.1", SOCKS_PORT, True)
                s.settimeout(CONNECT_TIMEOUT)
                s.connect((target, 80))
                s.settimeout(120 + len(token) / 20000)
                send_frame(s, token)
                s.settimeout(ACK_TIMEOUT)
                reply = recv_frame(s)
            if not reply:
                return False
            rh, _ = self.unseal(reply)
            return rh.get("type") == "ack" and rh.get("id") == mid
        except Exception:
            return False

    def _send(self, htype, fields=None, body=b"", targets=None, attempts=3):
        fields = fields or {}
        mid = uuid.uuid4().hex  # same id on retries so duplicates are dropped
        for i in range(attempts):
            with self.lock:
                tl = targets or [
                    t for t in (self.c["peer_onion"], self.c["peer_next"]) if t
                ]
            for t in tl:
                if self._try(t, htype, fields, body, mid):
                    return True
            if i < attempts - 1:
                time.sleep(min(5 * (i + 1), 20))
        return False

    def _connector(self):
        """Keep knocking on the peer's address until they answer."""
        delay = 5
        while self.running and not self.connected:
            if self.c["peer_onion"]:
                if self._send("hello", {"onion": self.c["my_onion"]}, attempts=1):
                    self._mark_connected()
                    return
            time.sleep(delay)
            delay = min(delay * 2, 60)

    def _outbox_worker(self):
        """Sends queued messages one at a time so they stay in order."""
        while self.running:
            item = self.outbox.get()
            if item is None:
                return
            kind, payload, entry = item
            try:
                if kind == "text":
                    ok = self._send("text", body=payload.encode("utf-8"), attempts=3)
                else:
                    with open(payload, "rb") as fh:
                        data = fh.read()
                    ok = self._send(
                        "file",
                        {"name": os.path.basename(payload), "size": len(data)},
                        body=data,
                        attempts=2,
                    )
            except Exception as e:
                ok = False
                out(f"[!] Send error: {e}")
            with self.lock:
                entry["delivered"] = ok
            self.save()
            if not ok:
                out("[!] Not delivered (peer offline?). It is kept in your history.")

    # ---- user interface ---------------------------------------------------
    def _print_history(self, n):
        hist = self.c["history"][-n:]
        if not hist:
            return
        print(f"--- last {len(hist)} messages ---")
        for e in hist:
            who = "you" if e["dir"] == "out" else self.c["name"]
            d = e.get("delivered", True)
            if e["dir"] == "in" or d is True:
                flag = ""
            elif d is False:
                flag = " (not delivered)"
            else:
                flag = " (unconfirmed)"
            print(f"[{fmt_ts(e['ts'])}] {who}: {e['text']}{flag}")
        print("---")

    def run_chat(self):
        c = self.c
        self._print_history(15)
        print("Commands: /file <path>   /rotate   /status   /history [n]   /quit")
        while True:
            try:
                line = input("> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not line:
                continue
            if line in ("/quit", "/exit", "exit"):
                break

            if line == "/status":
                state = "connected" if self.connected else "not connected"
                rot = "pending" if c["next_onion"] else "idle"
                print(f"Contact:  {c['name']}")
                print(f"My onion: {c['my_onion']}")
                print(f"Peer:     {c['peer_onion'] or '(has not joined yet)'}")
                print(f"State:    {state}, rotation {rot}, rotations done {c['epoch']}")
            elif line == "/rotate":
                if self.connected:
                    self.want_rotate = True
                    print("[*] Rotation requested.")
                else:
                    print("[!] Not connected yet.")
            elif line.startswith("/history"):
                parts = line.split()
                n = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 30
                self._print_history(n)
            elif line.startswith("/file "):
                path = os.path.expanduser(line.split(" ", 1)[1].strip().strip("'\""))
                if not c["peer_onion"]:
                    print("[!] Your peer has not joined yet.")
                elif not os.path.isfile(path):
                    print(f"[!] No such file: {path}")
                elif os.path.getsize(path) > MAX_FILE:
                    print(f"[!] File too large (limit {MAX_FILE // (1024 * 1024)} MB).")
                else:
                    entry = self._log(
                        "out",
                        f"[file sent] {os.path.basename(path)} "
                        f"({os.path.getsize(path)} bytes)",
                    )
                    self.outbox.put(("file", path, entry))
                    print("[*] File queued.")
            elif line.startswith("/"):
                print("[!] Unknown command.")
            else:
                if not c["peer_onion"]:
                    print("[!] Your peer has not joined yet.")
                    continue
                entry = self._log("out", line)
                self.outbox.put(("text", line, entry))


# ----------------------------------------------------------------------------
# Startup menu
# ----------------------------------------------------------------------------
def ask_onion(prompt):
    while True:
        v = input(prompt).strip().lower()
        v = v.replace("http://", "").replace("https://", "").rstrip("/")
        if ONION_RE.match(v):
            return v
        print("That is not a valid v3 onion address (56 characters + .onion).")


def create_contact():
    print("\n  h) Host - generate a passphrase and share it with your peer")
    print("  j) Join - enter the address and passphrase your peer gave you")
    while True:
        mode = input("Host or Join? [h/j]: ").strip().lower()
        if mode in ("h", "j"):
            break
    name = input("Name for this contact: ").strip() or "contact"
    if mode == "h":
        secret = base64.urlsafe_b64encode(os.urandom(16)).decode().rstrip("=")
        return new_contact(name, "H", secret, None)
    onion = ask_onion("Peer's onion address: ")
    secret = ""
    while not secret:
        secret = input("Passphrase: ").strip()
    return new_contact(name, "J", secret, onion)


def pick_contact(store):
    while True:
        contacts = store.list_contacts()
        if not contacts:
            return create_contact()

        print("\nSaved chats:")
        for i, c in enumerate(contacts, 1):
            if c["peer_onion"]:
                info = f"{len(c['history'])} messages"
            else:
                info = "waiting for peer to join"
            print(f"  {i}) {c['name']:<16} last active {fmt_ts(c['last_active'])}  ({info})")
        print("  n) New chat")
        print("  d) Delete a chat")
        print("  q) Quit")
        ch = input("Choose a number to continue, or n/d/q: ").strip().lower()

        if ch == "q":
            sys.exit(0)
        if ch == "n":
            return create_contact()
        if ch == "d":
            n = input("Number to delete: ").strip()
            if n.isdigit() and 1 <= int(n) <= len(contacts):
                target = contacts[int(n) - 1]
                ok = input(f"Delete '{target['name']}' and its history? [y/N] ")
                if ok.strip().lower() == "y":
                    store.delete_contact(target["id"])
            continue
        if ch.isdigit() and 1 <= int(ch) <= len(contacts):
            return contacts[int(ch) - 1]
        print("Invalid choice.")


def show_invite(c):
    print("=" * 56)
    print("Send your peer these two values over a channel you trust:")
    print(f"  Onion address: {c['my_onion']}")
    print(f"  Passphrase:    {c['secret']}")
    print("Waiting for them to join. The address can take a minute or")
    print("two to become reachable. You can already type /status.")
    print("=" * 56)


def main():
    state = {"session": None}

    def on_signal(signum, frame):
        s = state["session"]
        if s:
            s.shutdown()  # saves the chat before exiting
        os._exit(0)

    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), on_signal)

    print("=== Ghost Pipe v2 - anonymous chat over Tor ===")
    store = Store()
    store.unlock()

    try:
        contact = pick_contact(store)
    except (EOFError, KeyboardInterrupt):
        print()
        return

    ctl = start_tor()
    session = Session(store, ctl, contact)
    state["session"] = session
    try:
        session.start()
        if not contact["peer_onion"]:
            show_invite(contact)
        else:
            print(f"[*] Reconnecting to '{contact['name']}'...")
        session.run_chat()
    finally:
        session.shutdown()
        print("Chat saved. Bye.")


if __name__ == "__main__":
    main()

