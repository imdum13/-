from db import get_connection


def add_log(user_id, action, target_type=None, target_id=None):
    # 사용자의 행동을 logs 테이블에 저장하는 함수
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    INSERT INTO logs (user_id, action, target_type, target_id)
    VALUES (?, ?, ?, ?)
    """, (user_id, action, target_type, target_id))

    conn.commit()
    conn.close()


def view_logs():
    # 관리자용 로그 조회 기능
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    SELECT l.id, u.username, l.action, l.target_type, l.target_id, l.created_at
    FROM logs l
    LEFT JOIN users u ON l.user_id = u.id
    ORDER BY l.id DESC
    """)

    logs = cursor.fetchall()
    conn.close()

    print("\n===== 시스템 로그 =====")

    if not logs:
        print("기록된 로그가 없습니다.")
        return

    for log in logs:
        print(
            f"로그ID: {log[0]} | 사용자: {log[1]} | 행동: {log[2]} | "
            f"대상: {log[3]} | 대상ID: {log[4]} | 시간: {log[5]}"
        )