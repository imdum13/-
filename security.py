import hashlib
import hmac
import os
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()


def get_master_key():
    key = os.getenv("MASTER_KEY")

    if not key:
        raise ValueError("MASTER_KEY가 설정되지 않았습니다. .env 파일을 확인하세요.")

    return key.encode()


def encrypt_text(plain_text):
    key = get_master_key()
    fernet = Fernet(key)
    encrypted_data = fernet.encrypt(plain_text.encode())
    return encrypted_data.decode()


def decrypt_text(encrypted_text):
    key = get_master_key()
    fernet = Fernet(key)
    decrypted_data = fernet.decrypt(encrypted_text.encode())
    return decrypted_data.decode()


def create_hash(text):
    return hashlib.sha256(text.encode()).hexdigest()


def verify_hash(text, saved_hash):
    current_hash = create_hash(text)
    return current_hash == saved_hash


def create_approval_signature(content_hash, admin_id, approved_at):
    # 전자 승인 서명 생성
    # 문서 해시 + 승인자 + 승인시간을 MASTER_KEY 기반 HMAC-SHA256으로 서명
    message = f"{content_hash}|{admin_id}|{approved_at}"
    key = get_master_key()

    signature = hmac.new(
        key,
        message.encode(),
        hashlib.sha256
    ).hexdigest()

    return signature


def verify_approval_signature(content_hash, admin_id, approved_at, saved_signature):
    # 저장된 승인 서명과 현재 계산한 서명을 비교
    current_signature = create_approval_signature(content_hash, admin_id, approved_at)

    return hmac.compare_digest(current_signature, saved_signature)