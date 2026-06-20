from pathlib import Path

LOG_FILE = Path("sample_logs.txt")
FAILED_LOGIN_LIMIT = 3


def read_logs(file_path):
    """Read log entries from a text file."""
    if not file_path.exists():
        print("Log file not found.")
        return []

    with open(file_path, "r") as file:
        return file.readlines()


def count_failed_logins(logs):
    """Count failed login attempts for each IP address."""
    failed_attempts = {}

    for line in logs:
        parts = line.strip().split()

        if len(parts) < 4:
            continue

        ip_address = parts[2]
        status = parts[3]

        if status == "FAILED":
            if ip_address not in failed_attempts:
                failed_attempts[ip_address] = 0

            failed_attempts[ip_address] += 1

    return failed_attempts


def create_security_report(failed_attempts):
    """Print a security report based on failed login activity."""
    print("\nSECURITY LOG ANALYSIS REPORT")
    print("=" * 40)

    if not failed_attempts:
        print("No failed login attempts found.")
        return

    for ip_address, attempts in failed_attempts.items():
        print(f"IP Address: {ip_address}")
        print(f"Failed Login Attempts: {attempts}")

        if attempts >= FAILED_LOGIN_LIMIT:
            print("Status: SUSPICIOUS ACTIVITY DETECTED")
        else:
            print("Status: Normal")

        print("-" * 40)


def main():
    logs = read_logs(LOG_FILE)
    failed_attempts = count_failed_logins(logs)
    create_security_report(failed_attempts)


if __name__ == "__main__":
    main()
