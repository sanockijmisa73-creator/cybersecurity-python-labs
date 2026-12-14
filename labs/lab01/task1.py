"""Аналізатор надійності паролів."""

import random
import string
from collections import Counter

from shared.student import STUDENT_NAME, VARIANT_NUMBER

passwords = [
    "C2@Command",
    "plain123",
    "Backdoor@D3tect",
    "public123",
    "Rootk1t@Hunt",
    "access123",
    "Exploit@An4lysis",
    "basic",
    "Payload@D3code",
    "default123",
]

criteria = {
    "min_length": 10,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}

forbidden_passwords = {
    "plain123",
    "public123",
    "access123",
    "basic",
    "default123",
    "user",
}


def evaluate_password(password, counts):
    """Визначає рівень надійності пароля."""
    minimum = criteria["min_length"]

    if password in forbidden_passwords or len(password) < minimum:
        return "Заборонений"

    checks = [
        any(c.isdigit() for c in password),
        any(c.isupper() for c in password),
        any(c in string.punctuation for c in password),
        any(c.islower() for c in password),
    ]

    score = sum(checks)

    if all(checks[:3]):
        if len(password) >= minimum + 4 and counts[password] == 1:
            return "Дуже сильний"
        return "Сильний"

    if score >= 2:
        return "Середній"

    return "Слабкий"


def main():
    """Запускає аналіз паролів."""
    print(f"Студент: {STUDENT_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")

    selected = random.sample(range(len(passwords)), 3)
    extended = passwords + [passwords[i] for i in selected]
    counts = Counter(extended)

    print("-" * 65)
    print(f"{'Пароль':<22}{'Повторів':<12}{'Надійність'}")
    print("-" * 65)

    for password in extended:
        result = evaluate_password(password, counts)
        print(f"{password:<22}{counts[password]:<12}{result}")

    print("-" * 65)


if __name__ == "__main__":
    main()
