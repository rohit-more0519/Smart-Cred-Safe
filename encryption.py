from cryptography.fernet import Fernet

def load_key():
    return open("secret.key", "rb").read()

key = load_key()
fernet = Fernet(key)

def encrypt_password(password):
    return fernet.encrypt(password.encode()).decode()

def decrypt_password(encrypted_password):
    return fernet.decrypt(encrypted_password.encode()).decode()
