import hashlib
from db import get_connection
from log import add_log


def hash_password(password):
    # 비밀번호를 SHA-256 해시로 변환
    return hashlib.sha256(password.encode()).hexdigest()


def register_user():
    conn = get_connection()
    cursor = conn.cursor()

    print("\n===== 회원가입 =====")
    username = input("아이디 입력: ")
    password = input("비밀번호 입력: ")
    role = input("역할 입력(USER/ADMIN): ").upper()

    if role not in ["USER", "ADMIN"]:
        print("USER 또는 ADMIN만 입력 가능")
        conn.close()
        return

    password_hash = hash_password(password)

    try:
        cursor.execute("""
        INSERT INTO users (username, password_hash, role)
        VALUES (?, ?, ?)
        """, (username, password_hash, role))

        conn.commit()
        print("회원가입 완료")

    except Exception as e:
        print("회원가입 실패:", e)

    finally:
        conn.close()


def login_user():
    conn = get_connection()
    cursor = conn.cursor()

    print("\n===== 로그인 =====")
    username = input("아이디 입력: ")
    password = input("비밀번호 입력: ")

    password_hash = hash_password(password)

    cursor.execute("""
    SELECT id, username, role
    FROM users
    WHERE username = ? AND password_hash = ?
    """, (username, password_hash))

    user = cursor.fetchone()
    conn.close()

    if user:
        print(f"\n{user[1]}님 로그인 성공! 역할: {user[2]}")

        add_log(user[0], "LOGIN_SUCCESS", "user", user[0])

        return {
            "id": user[0],
            "username": user[1],
            "role": user[2]
        }

    print("로그인 실패")
    return None