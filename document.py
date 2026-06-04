from db import get_connection
from log import add_log
from security import (
    encrypt_text,
    decrypt_text,
    create_hash,
    verify_hash,
    create_approval_signature,
    verify_approval_signature
)


RISK_KEYWORDS = ["대외비", "비밀번호", "개인정보", "계약금", "내부자료", "주민번호", "계좌번호"]


def analyze_document_security(text):
    found_keywords = []

    for keyword in RISK_KEYWORDS:
        if keyword in text:
            found_keywords.append(keyword)

    return found_keywords


def upload_document(user):
    conn = get_connection()
    cursor = conn.cursor()

    print("\n===== 문서 업로드 =====")
    title = input("문서 제목 입력: ")
    content = input("문서 내용 입력: ")

    encrypted_content = encrypt_text(content)
    content_hash = create_hash(content)

    cursor.execute("""
    INSERT INTO documents (title, content, content_hash, owner_id, status)
    VALUES (?, ?, ?, ?, 'DRAFT')
    """, (title, encrypted_content, content_hash, user["id"]))

    doc_id = cursor.lastrowid

    conn.commit()
    conn.close()

    add_log(user["id"], "UPLOAD_DOCUMENT_ENCRYPTED", "document", doc_id)

    print("문서 업로드 완료!")
    print("저장 방식: AES 암호화")
    print("무결성 해시: SHA-256 저장")
    print("현재 상태: DRAFT")


def view_my_documents(user):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    SELECT id, title, status, created_at
    FROM documents
    WHERE owner_id = ?
    ORDER BY id DESC
    """, (user["id"],))

    documents = cursor.fetchall()
    conn.close()

    print("\n===== 내 문서 목록 =====")

    if not documents:
        print("등록된 문서가 없습니다.")
        return

    for doc in documents:
        print(f"문서 ID: {doc[0]} | 제목: {doc[1]} | 상태: {doc[2]} | 생성일: {doc[3]}")


def read_approved_document(user):
    conn = get_connection()
    cursor = conn.cursor()

    print("\n===== 승인 문서 열람 =====")

    cursor.execute("""
    SELECT id, title, status
    FROM documents
    WHERE owner_id = ? AND status IN ('APPROVED', 'LOCKED')
    ORDER BY id DESC
    """, (user["id"],))

    docs = cursor.fetchall()

    if not docs:
        print("열람 가능한 승인 문서가 없습니다.")
        conn.close()
        return

    print("\n[열람 가능 문서 목록]")
    for doc in docs:
        print(f"ID: {doc[0]} | 제목: {doc[1]} | 상태: {doc[2]}")

    doc_id = input("\n열람할 문서 ID 입력: ")

    cursor.execute("""
    SELECT id, title, content, content_hash, owner_id, status,
           approved_by, approved_at, approval_signature
    FROM documents
    WHERE id = ? AND owner_id = ?
    """, (doc_id, user["id"]))

    document = cursor.fetchone()

    if not document:
        conn.close()
        print("해당 문서를 찾을 수 없거나 권한이 없습니다.")
        return

    status = document[5]

    if status == "LOCKED":
        conn.close()
        print("이 문서는 무결성 또는 승인 서명 검증 실패로 LOCKED 상태입니다.")
        print("관리자 확인 전까지 접근할 수 없습니다.")
        return

    if status != "APPROVED":
        conn.close()
        print("승인된 문서만 열람할 수 있습니다.")
        print(f"현재 문서 상태: {status}")
        return

    try:
        decrypted_content = decrypt_text(document[2])
    except Exception:
        cursor.execute("""
        UPDATE documents
        SET status = 'LOCKED',
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """, (doc_id,))
        conn.commit()
        conn.close()

        add_log(user["id"], "DOCUMENT_DECRYPT_FAIL_LOCKED", "document", doc_id)

        print("복호화 실패: 암호화 키가 다르거나 데이터가 손상되었습니다.")
        print("보안 대응: 해당 문서를 LOCKED 상태로 전환했습니다.")
        return

    is_integrity_valid = verify_hash(decrypted_content, document[3])

    if not is_integrity_valid:
        cursor.execute("""
        UPDATE documents
        SET status = 'LOCKED',
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """, (doc_id,))
        conn.commit()
        conn.close()

        add_log(user["id"], "INTEGRITY_FAIL_LOCKED", "document", doc_id)

        print("무결성 검증 실패: 문서가 변조되었을 가능성이 있습니다.")
        print("보안 대응: 해당 문서를 LOCKED 상태로 전환했습니다.")
        return

    approved_by = document[6]
    approved_at = document[7]
    saved_signature = document[8]

    if not approved_by or not approved_at or not saved_signature:
        cursor.execute("""
        UPDATE documents
        SET status = 'LOCKED',
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """, (doc_id,))
        conn.commit()
        conn.close()

        add_log(user["id"], "APPROVAL_SIGNATURE_MISSING_LOCKED", "document", doc_id)

        print("승인 서명 정보가 누락되었습니다.")
        print("보안 대응: 해당 문서를 LOCKED 상태로 전환했습니다.")
        return

    is_signature_valid = verify_approval_signature(
        document[3],
        approved_by,
        approved_at,
        saved_signature
    )

    if not is_signature_valid:
        cursor.execute("""
        UPDATE documents
        SET status = 'LOCKED',
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """, (doc_id,))
        conn.commit()
        conn.close()

        add_log(user["id"], "APPROVAL_SIGNATURE_FAIL_LOCKED", "document", doc_id)

        print("전자 승인 서명 검증 실패: 승인 정보가 위조되었을 가능성이 있습니다.")
        print("보안 대응: 해당 문서를 LOCKED 상태로 전환했습니다.")
        return

    conn.close()

    print("\n===== 문서 내용 =====")
    print(f"제목: {document[1]}")
    print(f"내용: {decrypted_content}")
    print("\n무결성 검증 성공: 관리자 승인 후 문서가 변조되지 않았습니다.")
    print("전자 승인 서명 검증 성공: 승인 정보가 위조되지 않았습니다.")

    add_log(user["id"], "READ_DOCUMENT_SIGNATURE_OK", "document", doc_id)


def request_approval(user):
    conn = get_connection()
    cursor = conn.cursor()

    print("\n===== 승인 요청 =====")

    cursor.execute("""
    SELECT id, title, status
    FROM documents
    WHERE owner_id = ? AND status IN ('DRAFT', 'REJECTED')
    ORDER BY id DESC
    """, (user["id"],))

    docs = cursor.fetchall()

    if not docs:
        print("승인 요청 가능한 문서가 없습니다.")
        conn.close()
        return

    print("\n[승인 요청 가능 문서 목록]")
    for doc in docs:
        print(f"ID: {doc[0]} | 제목: {doc[1]} | 상태: {doc[2]}")

    doc_id = input("\n승인 요청할 문서 ID 입력: ")

    cursor.execute("""
    SELECT id, status
    FROM documents
    WHERE id = ? AND owner_id = ?
    """, (doc_id, user["id"]))

    document = cursor.fetchone()

    if not document:
        print("해당 문서를 찾을 수 없거나 권한이 없습니다.")
        conn.close()
        return

    status = document[1]

    if status == "LOCKED":
        print("LOCKED 상태의 문서는 승인 요청할 수 없습니다.")
        conn.close()
        return

    if status == "APPROVED":
        print("이미 승인된 문서는 다시 승인 요청할 수 없습니다.")
        conn.close()
        return

    if status == "PENDING":
        print("이미 승인 대기 중인 문서입니다.")
        conn.close()
        return

    cursor.execute("""
    UPDATE documents
    SET status = 'PENDING',
        updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
    """, (doc_id,))

    conn.commit()
    conn.close()

    add_log(user["id"], "REQUEST_APPROVAL", "document", doc_id)

    print("승인 요청 완료! 현재 상태: PENDING")


def view_all_documents():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    SELECT d.id, d.title, u.username, d.status, d.created_at
    FROM documents d
    JOIN users u ON d.owner_id = u.id
    ORDER BY d.id DESC
    """)

    documents = cursor.fetchall()
    conn.close()

    print("\n===== 전체 문서 목록 =====")

    if not documents:
        print("등록된 문서가 없습니다.")
        return

    for doc in documents:
        print(f"문서 ID: {doc[0]} | 제목: {doc[1]} | 작성자: {doc[2]} | 상태: {doc[3]} | 생성일: {doc[4]}")


def view_pending_documents():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    SELECT d.id, d.title, u.username, d.created_at
    FROM documents d
    JOIN users u ON d.owner_id = u.id
    WHERE d.status = 'PENDING'
    ORDER BY d.id DESC
    """)

    documents = cursor.fetchall()
    conn.close()

    print("\n===== 승인 대기 문서 목록 =====")

    if not documents:
        print("승인 대기 문서가 없습니다.")
        return

    for doc in documents:
        print(f"문서 ID: {doc[0]} | 제목: {doc[1]} | 작성자: {doc[2]} | 요청일: {doc[3]}")


def review_document_before_approval(admin):
    conn = get_connection()
    cursor = conn.cursor()

    print("\n===== 승인 전 문서 검토 =====")

    cursor.execute("""
    SELECT d.id, d.title, u.username
    FROM documents d
    JOIN users u ON d.owner_id = u.id
    WHERE d.status = 'PENDING'
    ORDER BY d.id DESC
    """)

    docs = cursor.fetchall()

    if not docs:
        print("승인 대기 문서가 없습니다.")
        conn.close()
        return

    print("\n[승인 대기 문서 목록]")
    for doc in docs:
        print(f"ID: {doc[0]} | 제목: {doc[1]} | 작성자: {doc[2]}")

    doc_id = input("\n검토할 문서 ID 입력: ")

    cursor.execute("""
    SELECT id, title, content, content_hash, status
    FROM documents
    WHERE id = ?
    """, (doc_id,))

    document = cursor.fetchone()
    conn.close()

    if not document:
        print("해당 문서를 찾을 수 없습니다.")
        return

    if document[4] == "LOCKED":
        print("LOCKED 상태 문서는 검토할 수 없습니다.")
        return

    try:
        decrypted_content = decrypt_text(document[2])
    except Exception:
        print("복호화 실패: 문서 데이터가 손상되었거나 키가 다릅니다.")
        return

    print("\n===== 문서 내용 =====")
    print(f"제목: {document[1]}")
    print(f"내용: {decrypted_content}")

    is_valid = verify_hash(decrypted_content, document[3])

    if is_valid:
        print("\n무결성 검증 성공")
    else:
        print("\n무결성 검증 실패: 승인 전 확인 필요")

    found_keywords = analyze_document_security(decrypted_content)

    print("\n===== AI 보안 분석 결과 =====")

    if found_keywords:
        print(f"위험 키워드 {len(found_keywords)}개 발견: {', '.join(found_keywords)}")
        print("승인 전 재검토를 권장합니다.")
        add_log(admin["id"], "AI_SECURITY_REVIEW_RISK_FOUND", "document", doc_id)
    else:
        print("위험 키워드가 발견되지 않았습니다.")
        print("보안 분석 결과: 승인 가능성이 높습니다.")
        add_log(admin["id"], "AI_SECURITY_REVIEW_OK", "document", doc_id)


def approve_document(admin):
    conn = get_connection()
    cursor = conn.cursor()

    print("\n===== 문서 승인 =====")

    cursor.execute("""
    SELECT d.id, d.title, u.username
    FROM documents d
    JOIN users u ON d.owner_id = u.id
    WHERE d.status = 'PENDING'
    ORDER BY d.id DESC
    """)

    docs = cursor.fetchall()

    if not docs:
        print("승인 가능한 PENDING 문서가 없습니다.")
        conn.close()
        return

    print("\n[승인 가능 문서 목록]")
    for doc in docs:
        print(f"ID: {doc[0]} | 제목: {doc[1]} | 작성자: {doc[2]}")

    doc_id = input("\n승인할 문서 ID 입력: ")

    cursor.execute("""
    SELECT id, status, content_hash
    FROM documents
    WHERE id = ?
    """, (doc_id,))

    document = cursor.fetchone()

    if not document:
        print("해당 문서를 찾을 수 없습니다.")
        conn.close()
        return

    if document[1] == "LOCKED":
        print("LOCKED 상태의 문서는 승인할 수 없습니다.")
        conn.close()
        return

    if document[1] != "PENDING":
        print("PENDING 상태의 문서만 승인할 수 있습니다.")
        conn.close()
        return

    cursor.execute("SELECT CURRENT_TIMESTAMP")
    approved_at = cursor.fetchone()[0]

    approval_signature = create_approval_signature(
        document[2],
        admin["id"],
        approved_at
    )

    cursor.execute("""
    UPDATE documents
    SET status = 'APPROVED',
        approved_by = ?,
        approved_at = ?,
        approval_signature = ?,
        updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
    """, (admin["id"], approved_at, approval_signature, doc_id))

    conn.commit()
    conn.close()

    add_log(admin["id"], "APPROVE_DOCUMENT_WITH_SIGNATURE", "document", doc_id)

    print("문서 승인 완료! 상태: APPROVED")
    print("전자 승인 서명 생성 완료")


def reject_document(admin):
    conn = get_connection()
    cursor = conn.cursor()

    print("\n===== 문서 반려 =====")

    cursor.execute("""
    SELECT d.id, d.title, u.username
    FROM documents d
    JOIN users u ON d.owner_id = u.id
    WHERE d.status = 'PENDING'
    ORDER BY d.id DESC
    """)

    docs = cursor.fetchall()

    if not docs:
        print("반려 가능한 PENDING 문서가 없습니다.")
        conn.close()
        return

    print("\n[반려 가능 문서 목록]")
    for doc in docs:
        print(f"ID: {doc[0]} | 제목: {doc[1]} | 작성자: {doc[2]}")

    doc_id = input("\n반려할 문서 ID 입력: ")

    cursor.execute("""
    SELECT id, status
    FROM documents
    WHERE id = ?
    """, (doc_id,))

    document = cursor.fetchone()

    if not document:
        print("해당 문서를 찾을 수 없습니다.")
        conn.close()
        return

    if document[1] == "LOCKED":
        print("LOCKED 상태의 문서는 이미 접근 차단된 상태입니다.")
        conn.close()
        return

    if document[1] != "PENDING":
        print("PENDING 상태의 문서만 반려할 수 있습니다.")
        conn.close()
        return

    cursor.execute("""
    UPDATE documents
    SET status = 'REJECTED',
        approved_by = ?,
        updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
    """, (admin["id"], doc_id))

    conn.commit()
    conn.close()

    add_log(admin["id"], "REJECT_DOCUMENT", "document", doc_id)

    print("문서 반려 완료! 상태: REJECTED")


def unlock_document(admin):
    conn = get_connection()
    cursor = conn.cursor()

    print("\n===== LOCKED 문서 해제 =====")

    cursor.execute("""
    SELECT d.id, d.title, u.username, d.updated_at
    FROM documents d
    JOIN users u ON d.owner_id = u.id
    WHERE d.status = 'LOCKED'
    ORDER BY d.id DESC
    """)

    docs = cursor.fetchall()

    if not docs:
        print("LOCKED 상태 문서가 없습니다.")
        conn.close()
        return

    print("\n[LOCKED 문서 목록]")
    for doc in docs:
        print(f"ID: {doc[0]} | 제목: {doc[1]} | 작성자: {doc[2]} | 잠금시간: {doc[3]}")

    doc_id = input("\n해제할 문서 ID 입력: ")

    cursor.execute("""
    SELECT id, status
    FROM documents
    WHERE id = ?
    """, (doc_id,))

    document = cursor.fetchone()

    if not document:
        print("해당 문서를 찾을 수 없습니다.")
        conn.close()
        return

    if document[1] != "LOCKED":
        print("LOCKED 상태의 문서만 해제할 수 있습니다.")
        conn.close()
        return

    cursor.execute("""
    UPDATE documents
    SET status = 'PENDING',
        updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
    """, (doc_id,))

    conn.commit()
    conn.close()

    add_log(admin["id"], "UNLOCK_DOCUMENT_TO_PENDING", "document", doc_id)

    print("LOCKED 문서를 PENDING 상태로 되돌렸습니다.")