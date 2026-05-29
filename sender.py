import socket
import json
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import base64

# =========================
# GENERATE RSA KEYS
# =========================
# Create RSA key pair (private and public key)
# The private key is used for signing
# The public key will be sent for verification
key = RSA.generate(2048)

private_key = key
public_key = key.publickey()

# =========================
# USER INPUT
# =========================
# Ask the user to enter a message
message = input("Enter the message: ")

# =========================
# CREATE MESSAGE HASH
# =========================
# Convert the message into a SHA-256 hash
# This ensures message integrity
h = SHA256.new(message.encode())

# Display generated hash
print("Message hash:", h.hexdigest())

# =========================
# SIGN THE HASH
# =========================
# The hash is signed using the RSA private key
# This creates the digital signature
signature = pkcs1_15.new(private_key).sign(h)

# =========================
# PREPARE DATA FOR SENDING
# =========================
# Create a JSON structure containing:
# - the message
# - the signature
# - the public key
data = {
    "message": message,

    # Encode signature to Base64 so it can be sent as text
    "signature": base64.b64encode(signature).decode(),

    # Export public key as text
    "public_key": public_key.export_key().decode()
}

# =========================
# CREATE CLIENT SOCKET
# =========================
# Create TCP socket
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

# Connect to receiver application
client.connect(("localhost", 9999))

# Send JSON data
client.send(json.dumps(data).encode())

print("Message sent successfully ✔")

# =========================
# CLOSE CONNECTION
# =========================
client.close()
