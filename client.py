from crypto_utils import (
    sha256,
    generate_ecc_keypair,
    derive_shared_key,
    generate_nonce,
    derive_password_hash
)
from server import AuthServer

server = AuthServer()

def register():
    username = input("Username: ")
    password = input("Password: ")
    success, msg = server.register(username, password)
    print(msg)

def login():
    username = input("Username: ")
    password = input("Password: ")

    # Client generates nonce and keypair
    client_nonce = generate_nonce()
    client_private, client_public = generate_ecc_keypair()

    # Initiate handshake to get server nonce, public key, and salt
    server_nonce, server_public_key, salt = server.initiate_handshake(username, client_public)
    
    if server_nonce is None:
        print("Login failed: User not found")
        return

    # Derive shared session key
    session_key = derive_shared_key(client_private, server_public_key)
    
    # Derive password hash using PBKDF2 with retrieved salt
    password_hash = derive_password_hash(password, salt)

    # Compute authentication token with both nonces
    token = sha256(session_key + password_hash + client_nonce + server_nonce)
    print("Nc:", client_nonce.hex())
    print("Ns:", server_nonce.hex())
    print("Token:", token.hex())
    # Authenticate with token and both nonces
    success, result = server.authenticate(
        username,
        client_public,
        token,
        client_nonce,
        server_nonce
    )

    if success:
        # Verify server proof for mutual authentication
        server_proof = bytes.fromhex(result["server_proof"])
        expected_server_proof = sha256(session_key + b"server_auth" + client_nonce + server_nonce)
        
        if server_proof != expected_server_proof:
            print("Login failed: Server authentication failed")
            return
        
        print("Login successful")
        print("Session key:", result["session_key"])
    else:
        print("Login failed:", result)

if __name__ == "__main__":
    print("1. Register")
    print("2. Login")
    choice = input("Choice: ")

    if choice == "1":
        register()
    elif choice == "2":
        login()