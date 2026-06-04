from db import init_db
from auth import register_user, login_user
from document import (
    upload_document,
    view_my_documents,
    read_approved_document,
    request_approval,
    view_all_documents,
    view_pending_documents,
    approve_document,
    reject_document
)
from log import view_logs


def user_menu(user):
    while True:
        print("\n===== User Menu =====")
        print("1. 문서 업로드")
        print("2. 내 문서 조회")
        print("3. 승인 요청")
        print("4. 승인 문서 열람")
        print("5. 로그아웃")

        choice = input("선택: ")

        if choice == "1":
            upload_document(user)

        elif choice == "2":
            view_my_documents(user)

        elif choice == "3":
            request_approval(user)

        elif choice == "4":
            read_approved_document(user)

        elif choice == "5":
            print("로그아웃합니다.")
            break

        else:
            print("잘못된 선택입니다.")


def admin_menu(admin):
    while True:
        print("\n===== Admin Menu =====")
        print("1. 전체 문서 조회")
        print("2. 승인 대기 문서 조회")
        print("3. 문서 승인")
        print("4. 문서 반려")
        print("5. 로그 조회")
        print("6. 로그아웃")

        choice = input("선택: ")

        if choice == "1":
            view_all_documents()

        elif choice == "2":
            view_pending_documents()

        elif choice == "3":
            approve_document(admin)

        elif choice == "4":
            reject_document(admin)

        elif choice == "5":
            view_logs()

        elif choice == "6":
            print("로그아웃합니다.")
            break

        else:
            print("잘못된 선택입니다.")


def main():
    init_db()

    while True:
        print("\n===== SecureDoc =====")
        print("1. 회원가입")
        print("2. 로그인")
        print("3. 종료")

        choice = input("선택: ")

        if choice == "1":
            register_user()

        elif choice == "2":
            user = login_user()

            if user:
                if user["role"] == "USER":
                    user_menu(user)
                elif user["role"] == "ADMIN":
                    admin_menu(user)

        elif choice == "3":
            print("프로그램을 종료합니다.")
            break

        else:
            print("잘못된 선택입니다.")


if __name__ == "__main__":
    main()