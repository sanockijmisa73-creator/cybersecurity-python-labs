"""Реєстрація, автентифікація та логування."""

import csv
import hashlib
import hmac
import json
from datetime import datetime
from functools import wraps
from pathlib import Path

from shared.student import STUDENT_NAME, VARIANT_NUMBER

MIN_LENGTH = 16
SALT = f"{VARIANT_NUMBER:05d}"

DATA_DIR = Path(__file__).resolve().parent / "data"
CSV_FILE = DATA_DIR / "users.csv"
LOG_FILE = DATA_DIR / "log.json"

users_to_register = (
    ("user01", "DemoSecure@Pass01"),
    ("user02", "DemoSecure@Pass02"),
    ("user03", "DemoSecure@Pass03"),
    ("user04", "DemoSecure@Pass04"),
    ("user05", "DemoSecure@Pass05"),
    ("user06", "DemoSecure@Pass06"),
    ("user07", "DemoSecure@Pass07"),
    ("user08", "DemoSecure@Pass08"),
    ("user09", "DemoSecure@Pass09"),
    ("user10", "DemoSecure@Pass10"),
)


class ValidationError(Exception):
    """Помилка перевірки пароля."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Створює хеш SHA-512."""
    if not password or not salt:
        raise ValueError("Пароль або сіль порожні")

    if len(password) < MIN_LENGTH:
        raise ValidationError("Пароль коротший за 16 символів")

    return hashlib.sha512((password + salt).encode("utf-8")).hexdigest()


def create_user(username, password):
    """Створює запис користувача."""
    if not username:
        raise ValueError("Порожній логін")

    return username, generate_hash(password, SALT)


def create_users(users_list):
    """Записує користувачів у CSV."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    records = [create_user(*user) for user in users_list]

    with CSV_FILE.open("w", newline="", encoding="utf-8") as file:
        csv.writer(file).writerows(records)


def read_users():
    """Зчитує базу користувачів."""
    with CSV_FILE.open("r", encoding="utf-8") as file:
        return list(csv.reader(file))


def log_event(func):
    """Записує спроби авторизації у JSON."""

    @wraps(func)
    def wrapper(username, password):
        result = False

        try:
            result = func(username, password)
            return result
        finally:
            DATA_DIR.mkdir(parents=True, exist_ok=True)

            event = {
                "event": "login",
                "user": username,
                "result": "success" if result else "failure",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": [],
                "kwargs": {},
            }

            try:
                with LOG_FILE.open("r", encoding="utf-8") as file:
                    events = json.load(file)
            except FileNotFoundError:
                events = []

            events.append(event)

            with LOG_FILE.open("w", encoding="utf-8") as file:
                json.dump(events, file, ensure_ascii=False, indent=4)

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Перевіряє логін та пароль."""
    if not username or not password:
        raise ValueError("Логін або пароль порожні")

    password_hash = generate_hash(password, SALT)
    users_db = read_users()

    for name, stored_hash in users_db:
        if name == username:
            return hmac.compare_digest(stored_hash, password_hash)

    return False


def main():
    """Демонструє роботу системи."""
    print(f"Студент: {STUDENT_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("Алгоритм: SHA-512")
    print(f"Сіль: {SALT}")

    try:
        create_users(users_to_register)
        users_db = read_users()

        print(f"\nЗареєстровано користувачів: {len(users_db)}")
        print("\nБАЗА КОРИСТУВАЧІВ")
        print("-" * 60)

        for username, hash_value in users_db:
            print(f"{username:<10} {hash_value}")

        print("\nПЕРЕВІРКА АВТОРИЗАЦІЇ")

        attempts = (
            ("user01", "DemoSecure@Pass01"),
            ("user02", "IncorrectPassword123"),
            ("unknown", "DemoSecure@Pass01"),
            ("user03", "short"),
            ("user04", ""),
        )

        for username, password in attempts:
            try:
                result = login(username, password)
                status = "SUCCESS" if result else "FAILURE"
                print(f"{username}: {status}")
            except ValidationError as error:
                print(f"ValidationError: {error}")
            except ValueError as error:
                print(f"ValueError: {error}")

        print("\nФайл users.csv створено.")
        print("Файл log.json створено.")

    except FileNotFoundError as error:
        print(f"FileNotFoundError: {error}")
    except PermissionError as error:
        print(f"PermissionError: {error}")
    except OSError as error:
        print(f"IOError: {error}")
    except ValidationError as error:
        print(f"ValidationError: {error}")
    except ValueError as error:
        print(f"ValueError: {error}")


if __name__ == "__main__":
    main()
