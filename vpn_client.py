import socket
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from utils.crypto_utils import encrypt_message, set_session_key

HOST = '127.0.0.1'
PORT = 5002


def login_phase(client_socket):
    """Handle login, OTP verification, and session key setup"""
    username = input("Enter username: ")
    password = input("Enter password: ")

    # Step 1: Send username & password
    client_socket.sendall(username.encode())
    client_socket.recv(1024)  # ACK
    client_socket.sendall(password.encode())

    # Step 2: Wait for login response
    response = client_socket.recv(1024).decode()
    if response != "LOGIN_SUCCESS":
        print("[CLIENT] ❌ Invalid username or password")
        return False

    print("[CLIENT] Login successful ✅")
    print("Check your email for the OTP code...")

    # Step 3: Enter OTP
    otp = input("Enter 6-digit OTP: ")
    client_socket.sendall(otp.encode())

    otp_response = client_socket.recv(1024).decode()
    if otp_response != "OTP_SUCCESS":
        print("[CLIENT] ❌ MFA failed")
        return False

    print("[CLIENT] ✅ MFA successful")

    # Step 4: Generate RSA key pair
    rsa_key = RSA.generate(2048)
    private_key = rsa_key.export_key()
    public_key = rsa_key.publickey().export_key()

    # Step 5: Send public key to server
    client_socket.sendall(public_key)

    # Step 6: Receive AES session key (encrypted)
    encrypted_session_key = client_socket.recv(256)

    # Step 7: Decrypt AES key with private RSA key
    cipher_rsa = PKCS1_OAEP.new(RSA.import_key(private_key))
    session_key = cipher_rsa.decrypt(encrypted_session_key)

    # Step 8: Store session key
    set_session_key(session_key)
    print("[CLIENT] 🔐 Session key received and set securely")

    return True


# =========================
# MAIN CLIENT LOGIC
# =========================
print("[CLIENT] Connecting to server...")
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
    client_socket.connect((HOST, PORT))
    print("[CLIENT] Connected to server!")

    # --- Authentication Phase ---
    if not login_phase(client_socket):
        print("[CLIENT] Access denied. Connection closing.")
    else:
        print("[CLIENT] Access granted. Secure tunnel established 🔒")

        # --- Encrypted Communication Phase ---
        while True:
            msg = input("Enter message (or 'exit' to quit): ")
            if msg.lower() == 'exit':
                break
            encrypted = encrypt_message(msg)
            client_socket.sendall(encrypted)

