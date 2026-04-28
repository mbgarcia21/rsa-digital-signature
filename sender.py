import socket
import json
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import base64

# =========================
# GENERAR CLAVES RSA
# =========================
# Se crea un par de claves (privada y pública)
# La privada se usa para firmar
# La pública se enviará al receptor para verificar
key = RSA.generate(2048)
private_key = key
public_key = key.publickey()

# =========================
# ENTRADA DEL USUARIO
# =========================
# El usuario escribe el mensaje que quiere firmar
message = input("Introduce el mensaje: ")

# =========================
# CREAR HASH DEL MENSAJE
# =========================
# El mensaje se convierte en un resumen (SHA-256)
# Esto asegura integridad del contenido
h = SHA256.new(message.encode())

# Mostrar hash (MEJORA para explicación)
print("Hash del mensaje:", h.hexdigest())

# =========================
# FIRMAR EL HASH
# =========================
# El hash se cifra con la clave privada RSA
# Esto genera la firma digital
signature = pkcs1_15.new(private_key).sign(h)

# =========================
# PREPARAR DATOS PARA ENVÍO
# =========================
# Se convierte todo a JSON para enviarlo por socket
data = {
    "message": message,
    # La firma se codifica en base64 para poder enviarla como texto
    "signature": base64.b64encode(signature).decode(),
    # Se exporta la clave pública en formato texto
    "public_key": public_key.export_key().decode()
}

# =========================
# CONEXIÓN SOCKET CLIENTE
# =========================
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

# Conectarse al receptor (localhost puerto 9999)
client.connect(("localhost", 9999))

# Enviar datos en formato JSON
client.send(json.dumps(data).encode())

print("Mensaje enviado correctamente ✔")

# Cerrar conexión
client.close()