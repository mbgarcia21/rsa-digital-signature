import socket
import json
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import base64

# =========================
# CREAR SERVIDOR SOCKET
# =========================
# El receptor actúa como servidor esperando conexión
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

# Asociar IP local y puerto
server.bind(("localhost", 9999))

# Escuchar una conexión
server.listen(1)

print("Esperando conexión...")

# =========================
# ACEPTAR CONEXIÓN
# =========================
conn, addr = server.accept()
print("Conectado desde:", addr)

# =========================
# RECIBIR DATOS
# =========================
data = conn.recv(4096).decode()

# Convertir JSON a diccionario Python
data = json.loads(data)

# Extraer información recibida
message = data["message"]
signature = base64.b64decode(data["signature"])
public_key = RSA.import_key(data["public_key"])

# =========================
# CREAR HASH DEL MENSAJE RECIBIDO
# =========================
# El receptor calcula su propio hash del mensaje recibido
h = SHA256.new(message.encode())

print("Hash del mensaje recibido:", h.hexdigest())

# =========================
# VERIFICACIÓN DE FIRMA
# =========================
# Se intenta verificar la firma con la clave pública
try:
    pkcs1_15.new(public_key).verify(h, signature)
    print("Resultado: ✅ FIRMA VÁLIDA")
except:
    print("Resultado: ❌ FIRMA INVÁLIDA")

# =========================
# CERRAR CONEXIÓN
# =========================
conn.close()
server.close()