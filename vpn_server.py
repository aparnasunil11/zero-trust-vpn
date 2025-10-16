import socket
import random
import smtplib
import os
from email.message import EmailMessage
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from dotenv import load_dotenv
from utils.crypto_utils import decrypt_message, set_session_key

# =========================
# CONFIGURATION
# =========================
HOST = '127.0.0.1'
PORT = 5002

# Mock user database with emails
USERS = {
    "student": {"password": "1234", "email": "aparnavsunil1109@gmail.com"},
    "faculty": {"password": "abcd", "email": "aparnavsunil1109@gmail.com"},
    "admin": {"password": "admin", "email": "aparnavsunil1109@gmail.com"}
}

# Load sensitive config from .env
load_dotenv()
SMTP_SERVER = os.getenv("SMTP_SERVER")
SMTP_PORT = int(os.getenv("SMTP_PORT"))
SENDER_EMAIL = os.getenv("SENDER_EMAIL")
APP_PASSWORD = os.getenv("APP_PASSWORD")


def send_otp_email(recipient, otp):
    """Send OTP to user email using Gmail SMTP"""
    msg = EmailMessage()
    msg["Subject"] = "Your Zero Trust VPN OTP"
    msg["From"] = SENDER_EMAIL
    msg["To"] = recipient
    msg.set_content(f"Your OTP for VPN login is: {otp}\n\nThis OTP is valid for 2 minutes.")

    with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as smtp:
        smtp.starttls()
        smtp.login(SENDER_EMAIL, APP_PASSWORD)
        smtp.send_message(msg)

    print(f"[SERVER] ✅ OTP sent to {recipient}")


def authenticate_client(conn):
    """Authenticate user and perform email MFA + session key exchange"""
    try:
        # Step 1: Username
        username = conn.recv(1024).decode()
        conn.sendall(b"ACK_USERNAME")

        # Step 2: Password
        password = conn.recv(1024).decode()

        # Step 3: Check credentials
        if username in USERS and USERS[username]["password"] == password:
            conn.sendall(b"LOGIN_SUCCESS")
            print(f"[SERVER] {username} logged in successfully ✅")

            # Step 4: Send OTP
            otp = str(random.randint(100000, 999999))
            user_email = USERS[username]["email"]
            send_otp_email(user_email, otp)

            # Step 5: Receive OTP from client
            received_otp = conn.recv(1024).decode()
            if received_otp == otp:
                conn.sendall(b"OTP_SUCCESS")
                print(f"[SERVER] {username} passed MFA ✅")

                # Step 6: Generate AES session key (32 bytes = 256-bit)
                session_key = os.urandom(32)
                print(f"[SERVER] Generated new session key for {username}")

                # Step 7: Receive client public RSA key
                client_public_key_data = conn.recv(2048)
                client_public_key = RSA.import_key(client_public_key_data)

                # Step 8: Encrypt AES key using client's public key
                cipher_rsa = PKCS1_OAEP.new(client_public_key)
                encrypted_session_key = cipher_rsa.encrypt(session_key)
                conn.sendall(encrypted_session_key)

                # Step 9: Set local session key for decryption
                set_session_key(session_key)
                print(f"[SERVER] 🔐 Session key securely shared with {username}")
                return True, username
            else:
                conn.sendall(b"OTP_FAIL")
                print(f"[SERVER] {username} failed OTP ❌")
                return False, username
        else:
            conn.sendall(b"LOGIN_FAIL")
            print(f"[SERVER] Invalid credentials for {username}")
            return False, username

    except Exception as e:
        print(f"[SERVER] Authentication error: {e}")
        return False, None


# =========================
# MAIN SERVER LOGIC
# =========================
print(f"[SERVER] Starting on {HOST}:{PORT}")

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
    server_socket.bind((HOST, PORT))
    server_socket.listen()
    print("[SERVER] Waiting for client connection...")

    conn, addr = server_socket.accept()
    print(f"[SERVER] Connected with {addr}")

    with conn:
        success, user = authenticate_client(conn)
        if not success:
            print(f"[SERVER] Authentication failed for {user}. Closing connection.")
            conn.close()
        else:
            print(f"[SERVER] {user} authenticated + MFA verified. Starting encrypted tunnel 🔒")

            while True:
                data = conn.recv(4096)
                if not data:
                    break
                try:
                    decrypted = decrypt_message(data)
                    print(f"[SERVER] ({user}) Decrypted message: {decrypted}")
                except Exception as e:
                    print(f"[SERVER] Error decrypting: {e}")
