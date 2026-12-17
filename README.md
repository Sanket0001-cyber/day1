# day1


import os
import re
import json
import hashlib
import logging
import ipaddress
from collections import Counter
from datetime import datetime
from pathlib import Path

# ==========================================
# ADVANCED CYBER THREAT DETECTION SYSTEM
# Defensive Cybersecurity Project
# ==========================================

APP_NAME = "CYBER THREAT DETECTOR"
LOG_FILE = "security_events.log"
REPORT_FILE = "security_report.json"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

alerts = []


def banner():
    print("=" * 60)
    print("       ADVANCED CYBER THREAT DETECTION SYSTEM")
    print("                  VERSION 1.0")
    print("=" * 60)


def add_alert(category, message, severity="MEDIUM"):
    alert = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "category": category,
        "severity": severity,
        "message": message
    }

    alerts.append(alert)

    logging.warning(
        "%s | %s | %s",
        severity, category, message
    )

    print(f"\n[!] {severity} ALERT: {message}")


# ==========================================
# 1. FAILED LOGIN DETECTOR
# ==========================================

def login_detector():
    print("\nFAILED LOGIN DETECTOR")

    try:
        limit = int(input("Maximum allowed failed attempts: "))

        if not 1 <= limit <= 100:
            print("Choose a number between 1 and 100.")
            return

        log_file = input("Enter authorized login log file: ")

        if not os.path.isfile(log_file):
            print("Log file not found.")
            return

        failures = Counter()

        with open(log_file, "r", encoding="utf-8",
                  errors="replace") as file:

            for line in file:
                if "failed" in line.lower() or \
                   "authentication failure" in line.lower():

                    match = re.search(
                        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                        line
                    )

                    if match:
                        ip = match.group()

                        try:
                            ipaddress.ip_address(ip)
                            failures[ip] += 1
                        except ValueError:
                            continue

        print("\nLOGIN ANALYSIS")

        if not failures:
            print("No matching failed login entries found.")

        for ip, count in failures.items():
            print(f"{ip}: {count} failed attempts")

            if count >= limit:
                add_alert(
                    "LOGIN SECURITY",
                    f"Repeated failed logins from {ip}",
                    "HIGH"
                )

    except ValueError:
        print("Invalid number.")

    except OSError:
        print("Unable to read the log file.")


# ==========================================
# 2. IP ADDRESS ANALYZER
# ==========================================

def ip_analyzer():
    print("\nIP ADDRESS ANALYZER")

    address = input("Enter IP address: ")

    try:
        ip = ipaddress.ip_address(address)

        print("\nIP INFORMATION")
        print("Address:", ip)
        print("Version:", ip.version)
        print("Private:", ip.is_private)
        print("Public:", ip.is_global)
        print("Loopback:", ip.is_loopback)
        print("Multicast:", ip.is_multicast)

        if not ip.is_global:
            print("This is not a globally routable IP.")

    except ValueError:
        print("Invalid IP address.")


# ==========================================
# 3. FILE HASH CALCULATOR
# ==========================================

def calculate_hash(filename):
    sha256 = hashlib.sha256()

    with open(filename, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def file_hash_scanner():
    print("\nFILE HASH SCANNER")

    filename = input("Enter file path: ")

    try:
        if not os.path.isfile(filename):
            print("File not found.")
            return

        result = calculate_hash(filename)

        print("\nFILE SECURITY INFORMATION")
        print("Filename:", os.path.basename(filename))
        print("SHA-256:", result)

        print("\nHash generated successfully.")

    except PermissionError:
        print("Permission denied.")

    except OSError as error:
        print("Error:", error)


# ==========================================
# 4. MALWARE HASH CHECKER
# ==========================================

def malware_hash_checker():
    print("\nMALWARE HASH CHECKER")

    filename = input("Enter file path: ")

    # Add verified SHA-256 indicators from a trusted
    # threat intelligence source to this set.
    known_bad_hashes = set()

    try:
        if not os.path.isfile(filename):
            print("File not found.")
            return

        file_digest = calculate_hash(filename)

        print("File SHA-256:", file_digest)

        if file_digest in known_bad_hashes:
            add_alert(
                "MALWARE DETECTION",
                "File matched a known malicious hash.",
                "CRITICAL"
            )
        else:
            print(
                "No match in the configured hash database."
            )
            print(
                "This does NOT prove the file is safe."
            )

    except OSError as error:
        print("Error:", error)


# ==========================================
# 5. FILE INTEGRITY MONITOR
# ==========================================

def create_baseline():
    print("\nCREATE FILE INTEGRITY BASELINE")

    folder = input("Enter folder to monitor: ")

    if not os.path.isdir(folder):
        print("Folder does not exist.")
        return

    baseline = {}

    for root, dirs, files in os.walk(folder):
        dirs[:] = [
            directory for directory in dirs
            if directory != ".git"
        ]

        for filename in files:
            path = os.path.join(root, filename)

            try:
                baseline[path] = calculate_hash(path)
            except OSError:
                continue

    with open("integrity_baseline.json", "w") as file:
        json.dump(baseline, file, indent=4)

    print("Baseline created successfully.")
    print("Files monitored:", len(baseline))


def check_integrity():
    print("\nCHECK FILE INTEGRITY")

    if not os.path.isfile("integrity_baseline.json"):
        print("Create a baseline first.")
        return

    with open("integrity_baseline.json", "r") as file:
        baseline = json.load(file)

    changes = 0

    for path, old_hash in baseline.items():

        if not os.path.exists(path):
            add_alert(
                "FILE INTEGRITY",
                f"File missing: {path}",
                "HIGH"
            )
            changes += 1
            continue

        try:
            new_hash = calculate_hash(path)

            if new_hash != old_hash:
                add_alert(
                    "FILE INTEGRITY",
                    f"File modified: {path}",
                    "HIGH"
                )
                changes += 1

        except OSError:
            continue

    if changes == 0:
        print("No changes detected in monitored files.")

    print("Total changes:", changes)


# ==========================================
# 6. SUSPICIOUS URL CHECKER
# ==========================================

def url_checker():
    print("\nURL SECURITY CHECKER")

    url = input("Enter URL: ").strip()

    from urllib.parse import urlparse

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        print("Invalid URL scheme.")
        return

    if not parsed.hostname:
        print("Invalid URL.")
        return

    if parsed.username or parsed.password:
        add_alert(
            "URL SECURITY",
            "URL contains embedded credentials.",
            "HIGH"
        )

    if parsed.scheme != "https":
        add_alert(
            "URL SECURITY",
            "Website does not use HTTPS.",
            "MEDIUM"
        )

    print("Hostname:", parsed.hostname)
    print("Protocol:", parsed.scheme)
    print("Basic URL inspection complete.")
    print("This check cannot establish whether a website is safe.")


# ==========================================
# 7. SECURITY REPORT GENERATOR
# ==========================================

def generate_report():
    report = {
        "application": APP_NAME,
        "generated_at": datetime.now().isoformat(),
        "total_alerts": len(alerts),
        "alerts": alerts
    }

    with open(REPORT_FILE, "w") as file:
        json.dump(report, file, indent=4)

    print("\nSECURITY REPORT GENERATED")
    print("File:", REPORT_FILE)
    print("Total alerts:", len(alerts))


# ==========================================
# 8. VIEW SECURITY ALERTS
# ==========================================

def view_alerts():
    print("\nSECURITY ALERT HISTORY")

    if not alerts:
        print("No alerts recorded in this session.")
        return

    for index, alert in enumerate(alerts, 1):
        print("-" * 45)
        print("Alert:", index)
        print("Time:", alert["time"])
        print("Category:", alert["category"])
        print("Severity:", alert["severity"])
        print("Message:", alert["message"])


# ==========================================
# MAIN MENU
# ==========================================

def main():

    while True:

        banner()

        print("""
1. Failed Login Detector
2. IP Address Analyzer
3. File Hash Scanner
4. Malware Hash Checker
5. Create File Integrity Baseline
6. Check File Integrity
7. Suspicious URL Checker
8. Generate Security Report
9. View Security Alerts
0. Exit
""")

        choice = input("Select Option: ").strip()

        if choice == "1":
            login_detector()

        elif choice == "2":
            ip_analyzer()

        elif choice == "3":
            file_hash_scanner()

        elif choice == "4":
            malware_hash_checker()

        elif choice == "5":
            create_baseline()

        elif choice == "6":
            check_integrity()

        elif choice == "7":
            url_checker()

        elif choice == "8":
            generate_report()

        elif choice == "9":
            view_alerts()

        elif choice == "0":
            print("\nCyber Threat Detector shutting down.")
            break

        else:
            print("Invalid option.")

        input("\nPress Enter to return to menu...")


if __name__ == "__main__":
    main()
