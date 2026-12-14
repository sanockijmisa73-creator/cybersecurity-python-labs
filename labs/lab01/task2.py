"""Багаторівнева система контролю доступу."""

from shared.student import STUDENT_NAME, VARIANT_NUMBER

users = {
    "blockchain_dev": {
        "role": "blockchain_developer",
        "clearance": 3,
        "department": "Blockchain",
        "active": True,
    },
    "smart_contract_auditor": {
        "role": "contract_auditor",
        "clearance": 3,
        "department": "Audit",
        "active": True,
    },
    "crypto_trader": {
        "role": "trader",
        "clearance": 2,
        "department": "Trading",
        "active": True,
    },
    "wallet_user": {
        "role": "wallet_user",
        "clearance": 1,
        "department": "Users",
        "active": True,
    },
    "mining_pool": {
        "role": "miner",
        "clearance": 1,
        "department": "Mining",
        "active": False,
    },
}

resources = [
    ("smart_contracts", 3),
    ("audit_reports", 3),
    ("trading_algorithms", 2),
    ("wallet_interface", 1),
    ("private_keys", 3),
    ("public_blockchain", 1),
    ("defi_protocols", 3),
    ("validator_nodes", 3),
    ("market_data", 2),
    ("community_forum", 1),
]

security_levels = (
    "Public Blockchain",
    "Permissioned",
    "Private Network",
    "Institutional",
)

blocked_users = {
    "mining_pool",
    "flash_loan_attack",
    "rug_pull_scam",
}


def check_access(username, resource_level):
    """Перевіряє право доступу користувача."""
    user = users.get(username)

    if user is None:
        return "DENY (User not found)"

    if username in blocked_users:
        return "DENY (User is blocked)"

    if not user["active"]:
        return "DENY (Account inactive)"

    if user["clearance"] >= resource_level:
        return "ALLOW"

    return "DENY (Insufficient clearance)"


def main():
    """Демонструє роботу системи доступу."""
    print(f"Студент: {STUDENT_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")

    print("\nРЕСУРСИ СИСТЕМИ")
    print("-" * 60)

    for name, level in resources:
        print(f"{name:<25} {security_levels[level - 1]}")

    print("\nПЕРЕВІРКА ДОСТУПУ")
    print("-" * 60)

    for username in users:
        for name, level in resources:
            result = check_access(username, level)
            print(f"user={username} resource={name} -> {result}")

    print("\nПеревірка невідомого користувача:")
    print(check_access("unknown_user", 1))


if __name__ == "__main__":
    main()
