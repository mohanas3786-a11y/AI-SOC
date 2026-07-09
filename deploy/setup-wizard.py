#!/usr/bin/env python3
"""
AI-SOC Analyst — Setup Wizard
Interactive CLI for initial configuration.
Creates .env file with user-provided settings.
"""
import os
import socket
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"
ENV_TEMPLATE = {
    "DISABLE_AUTH": "false",
    "JWT_SECRET_KEY": "",
    "ADMIN_USER": "admin",
    "ADMIN_PASSWORD": "",
    "DATABASE_URL": "sqlite:///./output_artifacts/incidents.db",
    "SMTP_HOST": "",
    "SMTP_PORT": "587",
    "SMTP_USER": "",
    "SMTP_PASS": "",
    "SMTP_FROM": "ai-soc@localhost",
    "TWILIO_ACCOUNT_SID": "",
    "TWILIO_AUTH_TOKEN": "",
    "TWILIO_FROM": "",
    "TELEGRAM_BOT_TOKEN": "",
    "VIRUSTOTAL_API_KEY": "",
    "AUTO_BLOCK_THRESHOLD": "0.7",
}


def generate_secret() -> str:
    import secrets
    return secrets.token_urlsafe(32)


def prompt(label: str, default: str = "", secret: bool = False) -> str:
    if default:
        prompt_str = f"{label} [{default}]: "
    else:
        prompt_str = f"{label}: "
    try:
        if secret:
            import getpass
            value = getpass.getpass(prompt_str)
        else:
            value = input(prompt_str).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default if default else ""
    return value if value else default


def main():
    print("=" * 50)
    print("  AI-SOC Analyst — Setup Wizard")
    print("=" * 50)
    print("Press Enter to accept defaults in [brackets].")
    print()

    config = dict(ENV_TEMPLATE)

    # Authentication
    print("--- Authentication ---")
    config["ADMIN_USER"] = prompt("Admin username", config["ADMIN_USER"])
    config["ADMIN_PASSWORD"] = prompt("Admin password (min 8 chars)", secret=True)
    config["JWT_SECRET_KEY"] = prompt("JWT secret (leave blank to auto-generate)")
    if not config["JWT_SECRET_KEY"]:
        config["JWT_SECRET_KEY"] = generate_secret()
        print(f"  Generated JWT secret: {config['JWT_SECRET_KEY'][:16]}...")

    auth_choice = prompt("Enable authentication? (yes/no)", "yes").lower()
    config["DISABLE_AUTH"] = "false" if auth_choice in ("yes", "y", "true") else "true"

    # Database
    print("\n--- Database ---")
    db_choice = prompt("Database type (sqlite/postgres)", "sqlite").lower()
    if db_choice == "postgres":
        pg_host = prompt("PostgreSQL host", "localhost")
        pg_port = prompt("PostgreSQL port", "5432")
        pg_user = prompt("PostgreSQL user", "ai-soc")
        pg_pass = prompt("PostgreSQL password", secret=True)
        pg_db = prompt("PostgreSQL database", "ai-soc")
        config["DATABASE_URL"] = f"postgresql://{pg_user}:{pg_pass}@{pg_host}:{pg_port}/{pg_db}"
    else:
        config["DATABASE_URL"] = ENV_TEMPLATE["DATABASE_URL"]

    # Alerting
    print("\n--- Alerting (optional — press Enter to skip) ---")
    if prompt("Configure SMTP email? (yes/no)", "no").lower() in ("yes", "y"):
        config["SMTP_HOST"] = prompt("SMTP host")
        config["SMTP_PORT"] = prompt("SMTP port", config["SMTP_PORT"])
        config["SMTP_USER"] = prompt("SMTP user")
        config["SMTP_PASS"] = prompt("SMTP password", secret=True)
        config["SMTP_FROM"] = prompt("From address", config["SMTP_FROM"])

    if prompt("Configure Twilio SMS? (yes/no)", "no").lower() in ("yes", "y"):
        config["TWILIO_ACCOUNT_SID"] = prompt("Twilio Account SID")
        config["TWILIO_AUTH_TOKEN"] = prompt("Twilio Auth Token", secret=True)
        config["TWILIO_FROM"] = prompt("Twilio From number")

    if prompt("Configure Telegram bot? (yes/no)", "no").lower() in ("yes", "y"):
        config["TELEGRAM_BOT_TOKEN"] = prompt("Telegram Bot Token", secret=True)

    # Threat Intel
    print("\n--- Threat Intelligence ---")
    if prompt("Configure VirusTotal API key? (yes/no)", "no").lower() in ("yes", "y"):
        config["VIRUSTOTAL_API_KEY"] = prompt("VirusTotal API key", secret=True)

    # Auto-response
    print("\n--- Automated Response ---")
    config["AUTO_BLOCK_THRESHOLD"] = prompt("Auto-block risk threshold (0.0-1.0)", config["AUTO_BLOCK_THRESHOLD"])

    # Write .env file
    print(f"\nWriting configuration to {ENV_FILE}...")
    lines = []
    for key, value in config.items():
        lines.append(f"{key}={value}")

    ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    ENV_FILE.write_text("\n".join(lines) + "\n")
    print("Done!")

    hostname = socket.gethostname()
    print("\n" + "=" * 50)
    print("  Setup Complete!")
    print(f"  Dashboard: http://{hostname}:8000 (or via nginx)")
    print(f"  API Docs:  http://{hostname}:8000/docs")
    print("=" * 50)
    print("  Run: sudo systemctl start ai-soc-analyst")
    print("=" * 50)


if __name__ == "__main__":
    main()
