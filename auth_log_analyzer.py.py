# ==============================================================================
# Project: Log Analyzer - Python Fundamentals Final Project
# Student:(s371)
# Class code: XE105
# Lecturer: TrusterLabsAcademy
# ==============================================================================

import re

LOG_FILE = "/var/log/auth.log"


# Helper function: read the log file safely without modifying it
def read_log():
    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as file:
        return file.readlines()


# Helper function: extract the timestamp from a log line
def get_time(line):
    match = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})", line)
    return match.group(1) if match else "Unknown Time"


# Task 1.1, 1.2 & 1.3: extract every command run, with the time and user
def command_usage(lines):
    print("--- Command Usage in auth.log ---")
    for line in lines:
        if "sudo:" in line and "COMMAND=" in line:
            time = get_time(line)
            user_match = re.search(r"sudo:\s+([^\s:]+)", line)
            cmd_match = re.search(r"COMMAND=(.+)$", line)
            user = user_match.group(1) if user_match else "Unknown"
            command = cmd_match.group(1).strip() if cmd_match else "Unknown"
            print(f"[{time}] User: {user} | Command: {command}")


# Task 2.1: print the users that were added, with the time
def users_added(lines):
    print("\n--- Users Added ---")
    for line in lines:
        if "useradd" in line and "new user:" in line:
            time = get_time(line)
            name_match = re.search(r"name=([^,\s]+)", line)
            user = name_match.group(1) if name_match else "Unknown"
            print(f"[{time}] Added user: {user}")


# Task 2.2: print the users that were deleted, with the time
def users_deleted(lines):
    print("\n--- Users Deleted ---")
    for line in lines:
        if "userdel" in line and "delete user" in line:
            time = get_time(line)
            name_match = re.search(r"delete user '([^']+)'", line)
            user = name_match.group(1) if name_match else "Unknown"
            print(f"[{time}] Deleted user: {user}")


# Task 2.3: print the password changes, with the time
def password_changes(lines):
    print("\n--- Password Changes ---")
    for line in lines:
        if "passwd[" in line and "password changed for" in line:
            time = get_time(line)
            name_match = re.search(r"password changed for\s+([^\s]+)", line)
            user = name_match.group(1) if name_match else "Unknown"
            print(f"[{time}] Password changed for: {user}")


# Task 2.4: print when a user used the su command
def su_usage(lines):
    print("\n--- SU Command Usage ---")
    for line in lines:
        if "su[" in line and ("(to " in line or "FAILED SU" in line):
            time = get_time(line)
            details = line.strip().split("]: ", 1)[-1]
            print(f"[{time}] {details}")


# Task 2.5: print the users who used sudo, with the command they ran
def sudo_usage(lines):
    print("\n--- SUDO Command Usage ---")
    for line in lines:
        if "sudo:" in line and "COMMAND=" in line and "NOT in sudoers" not in line:
            time = get_time(line)
            user_match = re.search(r"sudo:\s+([^\s:]+)", line)
            cmd_match = re.search(r"COMMAND=(.+)$", line)
            user = user_match.group(1) if user_match else "Unknown"
            command = cmd_match.group(1).strip() if cmd_match else "Unknown"
            print(f"[{time}] {user} ran sudo: {command}")


# Task 2.6: print ALERT! when a user failed to use sudo, with the command they tried
def failed_sudo(lines):
    print("\n--- Failed SUDO Attempts ---")
    for line in lines:
        if "sudo:" in line and "COMMAND=" in line:
            if "NOT in sudoers" in line or "incorrect password" in line or "authentication failure" in line:
                time = get_time(line)
                user_match = re.search(r"sudo:\s+([^\s:]+)", line)
                cmd_match = re.search(r"COMMAND=(.+)$", line)
                user = user_match.group(1) if user_match else "Unknown"
                command = cmd_match.group(1).strip() if cmd_match else "Unknown"
                print(f"ALERT! [{time}] {user} failed sudo trying: {command}")


# Creativity: security summary report & brute-force risk alert
def security_summary(lines):
    print("\n--- Security Summary Report ---")
    total_sudo = sum(1 for line in lines if "sudo:" in line and "COMMAND=" in line)
    failed_sudo_count = sum(1 for line in lines if "sudo:" in line and "NOT in sudoers" in line)
    failed_su_count = sum(1 for line in lines if "FAILED SU" in line)

    print(f"Total sudo commands logged : {total_sudo}")
    print(f"Failed sudo attempts       : {failed_sudo_count}")
    print(f"Failed su attempts         : {failed_su_count}")

    if failed_sudo_count > 0 or failed_su_count >= 3:
        print("WARNING: Unauthorized privilege escalation or repeated su failures detected!")
    else:
        print("STATUS OK: No suspicious privilege activity detected.")


# Main execution
def main():
    log_lines = read_log()
    command_usage(log_lines)
    users_added(log_lines)
    users_deleted(log_lines)
    password_changes(log_lines)
    su_usage(log_lines)
    sudo_usage(log_lines)
    failed_sudo(log_lines)
    security_summary(log_lines)


if __name__ == "__main__":
    main()
