import json
from cryptography.hazmat.primitives import serialization
from crypto_utils import (
    sha256, 
    generate_ecc_keypair, 
    derive_shared_key, 
    generate_nonce,
    derive_password_hash,
    generate_salt,
    secure_compare
)

DB_FILE = "users_db.json"

class AuthServer:
    def __init__(self):
        self.active_nonces = {}
        self.private_key, self.public_key = generate_ecc_keypair()

    def load_db(self):
        with open(DB_FILE, "r") as f:
            return json.load(f)

    def save_db(self, data):
        with open(DB_FILE, "w") as f:
            json.dump(data, f, indent=4)

    def register(self, username, password):
        db = self.load_db()
        if username in db:
            return False, "User already exists"

        # Generate random salt and derive password hash using PBKDF2
        salt = generate_salt()
        password_hash = derive_password_hash(password, salt)

        db[username] = {
            "salt": salt.hex(),
            "password_hash": password_hash.hex()
        }
        self.save_db(db)
        return True, "Registration successful"

    def initiate_handshake(self, username, client_public_key):
        """Server generates its nonce and returns it with server public key and user's salt"""
        db = self.load_db()
        if username not in db:
            return None, None, None
        
        server_nonce = generate_nonce()
        # Serialize public key to bytes for use as dictionary key
        key_bytes = client_public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.active_nonces[key_bytes] = server_nonce
        
        # Return salt so client can derive password hash
        salt = bytes.fromhex(db[username]["salt"])
        return server_nonce, self.public_key, salt

    def authenticate(self, username, client_public_key, token, client_nonce, server_nonce):
        db = self.load_db()
        if username not in db:
            return False, "User not found"
        
        # Serialize public key to bytes for dictionary lookup
        key_bytes = client_public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        if key_bytes not in self.active_nonces:
            return False, "Invalid session"

        stored_nonce = self.active_nonces.pop(key_bytes)

        if stored_nonce != server_nonce:
            return False, "Invalid nonce"
        
        session_key = derive_shared_key(self.private_key, client_public_key)
        
        # Retrieve salt and derive password hash using PBKDF2
        salt = bytes.fromhex(db[username]["salt"])
        stored_password_hash = bytes.fromhex(db[username]["password_hash"])
        
        # Reconstruct expected token using stored password hash
        expected_token = sha256(session_key + stored_password_hash + client_nonce + server_nonce)

        # Use constant-time comparison to prevent timing attacks
        if not secure_compare(expected_token, token):
            return False, "Authentication failed"

        # Compute server proof for mutual authentication
        server_proof = sha256(session_key + b"server_auth" + client_nonce + server_nonce)

        return True, {"session_key": session_key.hex(), "server_proof": server_proof.hex()}