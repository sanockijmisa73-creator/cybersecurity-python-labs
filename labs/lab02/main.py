import argparse
import logging
from datetime import timedelta
from pathlib import Path

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

from .task1 import Admin, User, UserAccount
from .task2 import SEVERITIES, analyze

logger = logging.getLogger(__name__)


def demo():
    print(f"Student: {STUDENT_NAME}")
    print(f"Group: {GROUP_NAME}")
    print(f"Variant: {VARIANT_NUMBER}")
    print("\n=== TASK 1: OOP DEMONSTRATION ===")
    user = User("student", "student@example.com", "DemoPass123!")
    account = UserAccount(user)
    print("\n1. User account:")
    print(account["user"])
    print("\n2. Authentication:")
    print("Failed login:", account.login("student", "wrong", "192.168.1.10"))
    print("Successful login:", account.login("student", "DemoPass123!", "192.168.1.10"))
    print("Authenticated:", account.is_authenticated())
    print("\n3. Email validation:")
    user.email = "student_new@example.com"
    print("Updated email:", user.email)
    try:
        user.email = "invalid-email"
    except ValueError as error:
        print("Validation error:", error)
    print("\n4. Administrator permissions:")
    admin = Admin("admin", "admin@example.com", "AdminDemo123!")
    admin.grant_permission("read_logs")
    admin.grant_permission("manage_users")
    print(admin)
    print("Can read logs:", admin.has_permission("read_logs"))
    admin.revoke_permission("manage_users")
    print("Remaining permissions:", sorted(admin.permissions))
    print("\n5. Session timeout:")
    account.session.last_activity -= timedelta(seconds=901)
    print("Authenticated after timeout:", account.is_authenticated())
    print("\n6. Logout:")
    account.logout()
    print("Authenticated:", account.is_authenticated())
    print("\n7. Audit log:")
    account.audit_log.show_all()


def main():
    parser = argparse.ArgumentParser(description="Cybersecurity laboratory 2")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("demo", help="Demonstrate OOP classes")
    edr = subparsers.add_parser("analyze", help="Analyze EDR alerts")
    edr.add_argument("--edr-log", type=Path, required=True)
    edr.add_argument("--min-severity", choices=SEVERITIES, default="Low")
    edr.add_argument("--out-csv", type=Path, required=True)
    edr.add_argument("--log-file", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "demo":
        demo()
    else:
        try:
            analyze(args.edr_log, args.min_severity, args.out_csv, args.log_file)
        except (OSError, ValueError, TypeError) as error:
            logger.error("Analysis failed: %s", error)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
