import base64
import hashlib
import hmac
TOKEN_PREFIX = 'enc:v1:'

class PrivacyKernel:
    """Small encryption boundary for values stored in the local database."""
    def __init__(self, secret_key, enabled=True):
        self.enabled = enabled
        self.secret_key = (secret_key or '').encode('utf-8')
        if self.enabled and not self.secret_key:
            raise RuntimeError('SECRET_KEY is required when privacy encryption is enabled.')
        self.fernet = None
        if self.enabled:
            try:
                from cryptography.fernet import Fernet
                key_material = hashlib.sha256((self.secret_key + b':rfid-gate-privacy:v1')).digest()
                self.fernet = Fernet(base64.urlsafe_b64encode(key_material))
                return None
                return None
            except ImportError as exc:
                raise RuntimeError('cryptography is required when PRIVACY_KERNEL_ENABLED=1. Install requirements.txt before starting the app.') from exc

    def is_token(self, value):
        return (isinstance(value, str) and value.startswith(TOKEN_PREFIX))

    def encrypt(self, value):
        if value is None:
            return None
        text = str(value)
        if (text == '' or self.is_token(text) or not self.enabled):
            return text
        token = self.fernet.encrypt(text.encode('utf-8')).decode('ascii')
        return f"{TOKEN_PREFIX}{token}"

    def decrypt(self, value):
        if value is None:
            return None
        text = str(value)
        if (not self.is_token(text) or not self.enabled):
            return text
        token = text[len(TOKEN_PREFIX):]
        return self.fernet.decrypt(token.encode('ascii')).decode('utf-8')

    def blind_index(self, value, namespace):
        if value is None:
            return None
        text = str(value)
        digest = hmac.new(self.secret_key, f"{namespace}:{text}".encode('utf-8'), hashlib.sha256).hexdigest()
        return digest
