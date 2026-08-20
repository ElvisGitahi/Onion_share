import os
import sys
import time
import socket
import socks
import threading
import json
import struct
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import os

# Path to the hostname file defined in your torrc (e.g., HiddenServiceDir)
# Update this path if your hidden service directory is located elsewhere
ONION_HOSTNAME_FILE = "/data/data/com.termux/files/home/ghost/.tor_me/service/hostname"

def display_local_onion_address():
    if os.path.exists(ONION_HOSTNAME_FILE):
        try:
            with open(ONION_HOSTNAME_FILE, "r") as f:
                onion_address = f.read().strip()
                print("=" * 50)
                print(f"YOUR TOR ADDRESS: {onion_address}")
                print("Share this address with your peer so they can connect.")
                print("=" * 50)
                return onion_address
        except Exception as e:
            print(f"[!] Could not read Tor hostname file: {e}")
    else:
        print("[!] Tor hostname file not found. Make sure Tor is running and your HiddenServiceDir path is correct.")
    return None

# Call this at startup
my_address = display_local_onion_address()

# Configuration Parameters
LOCAL_LISTEN_PORT = 6666  # Set to 6667 on Node B if running locally on the same host
TOR_SOCKS_PORT = 9050     # Set to 9051 on Node B if running locally on the same host
FIXED_SALT = b'ghost_pipe_static_salt_2026'

def derive_key(passphrase: str) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=FIXED_SALT,
        iterations=100_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode()))

def send_framed_data(sock, payload_bytes: bytes):
    """Frames data with a 4-byte big-endian length prefix to prevent chunk fragmentation."""
    length_prefix = struct.pack("!I", len(payload_bytes))
    sock.sendall(length_prefix + payload_bytes)

def recv_exact(sock, num_bytes: int) -> bytes:
    """Helper to read exact byte length from network socket stream."""
    buffer = bytearray()
    while len(buffer) < num_bytes:
        packet = sock.recv(num_bytes - len(buffer))
        if not packet:
            return None
        buffer.extend(packet)
    return bytes(buffer)

def recv_framed_data(sock) -> bytes:
    """Reads fixed length-prefixed binary frame."""
    raw_length = recv_exact(sock, 4)
    if not raw_length:
        return None
    length = struct.unpack("!I", raw_length)[0]
    return recv_exact(sock, length)

def receiver_thread(fernet: Fernet):
    """Listens for inbound Tor connections, decrypts JSON payload, and routes text/files."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', LOCAL_LISTEN_PORT))
        s.listen(5)
        print(f"\n[+] Local Receiver Engine Online on 127.0.0.1:{LOCAL_LISTEN_PORT}")
        
        while True:
            try:
                conn, _ = s.accept()
                with conn:
                    encrypted_data = recv_framed_data(conn)
                    if not encrypted_data:
                        continue
                    
                    # Decrypt frame using Fernet symmetric cipher
                    decrypted_json = fernet.decrypt(encrypted_data).decode('utf-8')
                    payload = json.loads(decrypted_json)
                    
                    msg_type = payload.get("type")
                    if msg_type == "text":
                        print(f"\n[Peer Message]: {payload.get('content')}\n> ", end="")
                    elif msg_type == "file":
                        filename = os.path.basename(payload.get("filename"))
                        file_bytes = base64.b64decode(payload.get("data"))
                        
                        out_path = f"received_{filename}"
                        with open(out_path, "wb") as f:
                            f.write(file_bytes)
                        print(f"\n[+] Incoming File Received: Saved as '{out_path}' ({len(file_bytes)} bytes)\n> ", end="")
            except Exception as e:
                print(f"\n[!] Receive/Decrypt Error: {e}\n> ", end="")

def send_payload(target_onion: str, payload_dict: dict, fernet: Fernet):
    """Encrypts payload dict and pushes frame over Tor SOCKS proxy."""
    try:
        json_bytes = json.dumps(payload_dict).encode('utf-8')
        encrypted_payload = fernet.encrypt(json_bytes)
        
        with socks.socksocket() as s:
            s.set_proxy(socks.SOCKS5, "127.0.0.1", TOR_SOCKS_PORT)
            s.settimeout(30.0)
            s.connect((target_onion, 80))
            send_framed_data(s, encrypted_payload)
            print("[+] Transmission Successful.")
    except Exception as e:
        print(f"[!] Transmission Failed: {e}")

def main():
    print("=== Tor Anonymous Dual File/Text Tunnel ===")
    target_onion = input("Enter Target Onion Address (.onion): ").strip()
    passphrase = input("Enter Shared Passphrase: ").strip()
    
    fernet = Fernet(derive_key(passphrase))
    
    # Start receiver background worker
    t = threading.Thread(target=receiver_thread, args=(fernet,), daemon=True)
    t.start()
    
    time.sleep(1)
    print("\nCommands:\n /file <path_to_file> - Send file\n exit - Terminate\n Type anything else to send as text message.")
    
    while True:
        try:
            cmd = input("\n> ").strip()
            if not cmd:
                continue
            if cmd.lower() == "exit":
                sys.exit(0)
            
            if cmd.startswith("/file "):
                filepath = cmd.split(" ", 1)[1].strip()
                if not os.path.exists(filepath):
                    print(f"[!] Local file path '{filepath}' does not exist.")
                    continue
                
                print(f"[*] Reading and encrypting '{filepath}'...")
                with open(filepath, "rb") as f:
                    file_b64 = base64.b64encode(f.read()).decode('utf-8')
                
                payload = {
                    "type": "file",
                    "filename": os.path.basename(filepath),
                    "data": file_b64
                }
                threading.Thread(target=send_payload, args=(target_onion, payload, fernet), daemon=True).start()
            else:
                payload = {
                    "type": "text",
                    "content": cmd
                }
                threading.Thread(target=send_payload, args=(target_onion, payload, fernet), daemon=True).start()
        except KeyboardInterrupt:
            sys.exit(0)

if __name__ == "__main__":
    main()
