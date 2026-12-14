"""Головний модуль лабораторної роботи."""

from labs.lab01 import task1, task2, task3
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main():
    """Запускає всі завдання лабораторної роботи."""
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")

    print("\n=== ЗАВДАННЯ 1 ===")
    task1.main()

    print("\n=== ЗАВДАННЯ 2 ===")
    task2.main()

    print("\n=== ЗАВДАННЯ 3 ===")
    task3.main()


if __name__ == "__main__":
    main()
