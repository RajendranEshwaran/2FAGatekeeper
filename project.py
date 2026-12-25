
"""
Gatekeeper: secure login with two-factor authentication (2FA)
CS50P Final Project

Commands:
    python3 project.py signup <username>
    python3 project.py login <username>
    python3 project.py code <secret_key> [--once]
    python3 project.py verify <secret_key> <code>
"""

import argparse
import base64
import getpass
import hashlib
import sys
import time
import struct
import qrcode
import secrets
import re
import hmac
import json

from urllib.parse import quote, urlencode

# ----------------------------------------------------------------------------
# Settings
# ----------------------------------------------------------------------------
APP_NAME = "RAJENDRAN ESHWARAN"     # name shown in the authenticator app
ACCOUNTS_FILE = "users.json"        # where accounts are saved (Day 9)
MAX_FAILED_ATTEMPTS = 5             # wrong tries before the account locks
LOCKOUT_SECONDS = 300               # how long the lock lasts (5 minutes)
BACKUP_CODE_COUNT = 8               # how many backup codes to give (Day 8)
BACKUP_CODE_LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"   # no 0/o or 1/l/i
CODE_LIFETIME_SECONDS = 30          # a new code every 30 seconds
CODE_LENGTH = 6                     # 6-digit codes


# ----------------------------------------------------------------------------
# Command-line interface
# ----------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Gatekeeper: secure login with 2FA")
    commands = parser.add_subparsers(dest="command", required=True)

    signup_command = commands.add_parser("signup", help="create an account")
    signup_command.add_argument("username")

    login_command = commands.add_parser("login", help="log in to an account")
    login_command.add_argument("username")

    code_command = commands.add_parser("code", help="show live codes (acts as the phone app)")
    code_command.add_argument("secret_key")
    code_command.add_argument("--once", action="store_true", help="print one code and exit")

    verify_command = commands.add_parser("verify", help="check one code against a secret key")
    verify_command.add_argument("secret_key")
    verify_command.add_argument("code")

    user_input = parser.parse_args()

    try:
        if user_input.command == "signup":
            signup(user_input.username)
    
        elif user_input.command == "login":
            print(f"[login] would log in: {user_input.username}")

        elif user_input.command == "code":
            show_live_code(user_input.secret_key, user_input.once)

        elif user_input.command == "verify":
            code_is_valid = is_code_valid(user_input.secret_key, user_input.code)
            print("✅ Valid code" if code_is_valid else "❌ Invalid code")
            sys.exit(0 if code_is_valid else 1)

    except ValueError as error:
        sys.exit(f"Error: {error}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nCancelled.")


# ----------------------------------------------------------------------------
# Secret keys
# ----------------------------------------------------------------------------
def create_secret_key(number_of_bytes=20):
    """Return a new random secret key as Base32 text (20 bytes = 160 bits)."""
    random_bytes = secrets.token_bytes(number_of_bytes)
    return base64.b32encode(random_bytes).decode().rstrip("=")


def secret_key_to_bytes(secret_key):
    """Turn Base32 secret-key text back into bytes. Raise ValueError if invalid."""
    cleaned_key = secret_key.replace(" ", "").upper()
    if not cleaned_key:
        raise ValueError("secret key is empty")
    cleaned_key += "=" * (-len(cleaned_key) % 8)          # restore padding
    try:
        return base64.b32decode(cleaned_key)
    except Exception:
        raise ValueError("secret key is not valid Base32")


# ----------------------------------------------------------------------------
# One-time code algorithms
# ----------------------------------------------------------------------------
def generate_counter_code(secret_key, counter, digits=CODE_LENGTH, algorithm="sha1"):
    """HOTP (RFC 4226): turn a secret key + a counter number into a one-time code."""
    key_bytes = secret_key_to_bytes(secret_key)
    counter_bytes = struct.pack(">Q", counter)                       # counter as 8 bytes
    hmac_result = hmac.new(key_bytes, counter_bytes, algorithm).digest()
    start_position = hmac_result[-1] & 0x0F                          # last 4 bits: 0-15
    four_bytes = hmac_result[start_position:start_position + 4]
    big_number = struct.unpack(">I", four_bytes)[0] & 0x7FFFFFFF     # never negative
    return str(big_number % 10 ** digits).zfill(digits)             # keep last 6 digits


def generate_time_code(secret_key, timestamp=None, slot_seconds=CODE_LIFETIME_SECONDS,
                       digits=CODE_LENGTH, algorithm="sha1"):
    """TOTP (RFC 6238): a counter code where the counter is the current 30-second slot."""
    if timestamp is None:
        timestamp = time.time()
    time_slot = int(timestamp) // slot_seconds
    return generate_counter_code(secret_key, time_slot, digits, algorithm)


# ----------------------------------------------------------------------------
# Checking codes
# ----------------------------------------------------------------------------
def normalize_code(typed_code):
    """Accept codes typed the way apps display them, e.g. '423 883' or '423-883'."""
    return typed_code.replace(" ", "").replace("-", "").strip()


def find_matching_time_slot(secret_key, typed_code, timestamp=None, allowed_drift_slots=1,
                            slot_seconds=CODE_LIFETIME_SECONDS):
    """
    Return the 30-second time slot the code belongs to, allowing a little clock
    drift either side, or None if it doesn't match any of them.
    """
    if timestamp is None:
        timestamp = time.time()
    typed_code = normalize_code(typed_code)
    if not re.fullmatch(r"\d{6}", typed_code):
        return None

    current_slot = int(timestamp) // slot_seconds
    for slot in range(current_slot - allowed_drift_slots, current_slot + allowed_drift_slots + 1):
        if hmac.compare_digest(generate_counter_code(secret_key, slot), typed_code):
            return slot
    return None          # checked every slot and none matched


def is_code_valid(secret_key, typed_code, timestamp=None, allowed_drift_slots=1):
    """True if the code is valid right now."""
    return find_matching_time_slot(secret_key, typed_code, timestamp, allowed_drift_slots) is not None


# ----------------------------------------------------------------------------
# Live code display
# ----------------------------------------------------------------------------
def show_live_code(secret_key, show_once=False):
    """Show the current code with a live countdown bar, like an authenticator app."""
    try:
        while True:
            now = time.time()
            seconds_left = CODE_LIFETIME_SECONDS - int(now) % CODE_LIFETIME_SECONDS
            countdown_bar = "█" * seconds_left + "░" * (CODE_LIFETIME_SECONDS - seconds_left)
            current_code = generate_time_code(secret_key, now)
            print(f"\r  {current_code}   {countdown_bar} {seconds_left:2d}s ", end="", flush=True)
            if show_once:
                print()
                return
            time.sleep(1)
    except KeyboardInterrupt:
        print()


# ----------------------------------------------------------------------------
# QR code for the phone
# ----------------------------------------------------------------------------
def build_authenticator_link(secret_key, account_name, app_name=APP_NAME):
    """Build the otpauth:// link that authenticator apps read from a QR code."""
    label = quote(f"{app_name}:{account_name}")
    settings = urlencode({
        "secret": secret_key,
        "issuer": app_name,
        "algorithm": "SHA1",
        "digits": CODE_LENGTH,
        "period": CODE_LIFETIME_SECONDS,
    })
    return f"otpauth://totp/{label}?{settings}"


def print_qr_code(text):
    """Draw a QR code for the given text in the terminal."""
    qr = qrcode.QRCode(border=1)
    qr.add_data(text)
    qr.print_ascii(invert=True)


# ----------------------------------------------------------------------------
# Usernames and passwords
# ----------------------------------------------------------------------------
def is_valid_username(username):
    """True if the username is 3-20 lowercase letters, digits or underscores."""
    return re.fullmatch(r"[a-z0-9_]{3,20}", username) is not None


def find_password_problems(password):
    """Return a list of rules the password breaks (an empty list means it's fine)."""
    problems = []
    if len(password) < 8:
        problems.append("at least 8 characters")
    if not re.search(r"[A-Za-z]", password):
        problems.append("at least one letter")
    if not re.search(r"\d", password):
        problems.append("at least one digit")
    return problems


def hash_password(password, salt=None):
    """Salted scrypt hash of a password. Returns (salt_hex, password_hash_hex)."""
    if salt is None:
        salt = secrets.token_bytes(16)
    password_hash = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex(), password_hash.hex()


def is_password_correct(password_attempt, salt_hex, stored_hash_hex):
    """Hash the attempt with the stored salt and compare in constant time."""
    _, attempt_hash = hash_password(password_attempt, bytes.fromhex(salt_hex))
    return hmac.compare_digest(attempt_hash, stored_hash_hex)

# ----------------------------------------------------------------------------
# Backup recovery codes
# ----------------------------------------------------------------------------

def create_backup_code(how_many=BACKUP_CODE_COUNT):
    """Return a list of easy-to-read one-time codes like 'k5b-56fr'. """
    backup_codes = []
    for _ in range(how_many):
        letters = "".join(secrets.choice(BACKUP_CODE_LETTERS) for _ in range(8))
        backup_codes.append(f"{letters[:4]}-{letters[4:]}")
    return backup_codes
    
def hash_backup_code(backup_code):
    """SHA-256 has of a backup code, ignoring case, spaces and the dash."""
    normalized = backup_code.strip().lower().replace("-", "").replace(" ", "")
    return hashlib.sha256(normalized.encode()).hexdigest()


def use_backup_code(stored_code_hashes, typed_code):
    """
    If the typed code matches an unused backup code, cross it off the list 
    and return True. Otherwise return false.
    """
    typed_hash = hash_backup_code(typed_code)
    for stored_hash in stored_code_hashes:
        if hmac.compare_digest(stored_hash, typed_hash):
            stored_code_hashes.remove(stored_hash)
            return True
        return False

# ----------------------------------------------------------------------------
# Accounts and Savings
# ----------------------------------------------------------------------------

def create_account_record(password):
    """ Buuild a new accout. Returns (account_record, plain_backup_codes)."""
    salt, password_hash = hash_password(password)
    backup_codes = create_backup_code()
    account_record = {
        "salt": salt,
        "password_hash": password_hash,
        "secret_key": create_secret_key(),
        "backup_code_hashes": [hash_backup_code(code) for code in backup_codes],
        "last_used_slot": -1,
        "failed_attempts": 0,
        "locked_until": 0,
    }
    return account_record, backup_codes

def load_accounts(accounts_file=ACCOUNTS_FILE):
    """ Read all the accounts from the JSON file (an empty dict if it doesnt exist yet)."""
    try:
        with open(accounts_file) as file:
            return json.load(file)
    except FileNotFoundError:
        return{}

def save_accounts(accounts, accounts_file=ACCOUNTS_FILE):
    """Write all accounts to the JSON file."""
    with open(accounts_file, "w") as file:
        json.dump(accounts, file, indent=2)

# ----------------------------------------------------------------------------
# Signup
# ----------------------------------------------------------------------------

def signup(username, accounts_file=ACCOUNTS_FILE):
    """Create a new account with password, 2FA and backup codes"""
    username = username.lower()
    if not is_valid_username(username):
        raise ValueError("Username must be 3-2- letters, digits or underscores")
    
    accounts = load_accounts(accounts_file)

    if username in accounts:
        raise ValueError("That username is already taken")
    
    password = getpass.getpass("Choose a password")
    password_problems = find_password_problems(password)

    if password_problems:
        raise ValueError("Weak passwords: needs" + ",".join(password_problems))
    if getpass.getpass("Repeat passwords:") != password:
        raise ValueError("Passwords do not match")
    
    accounts_record, backup_codes = create_account_record(password)
    secret_key = accounts_record["secret_key"]

    print_qr_code(build_authenticator_link(secret_key, username))
    print(f"\n Scan with your authenticator app, or enter this secret key: {secret_key}")

    #prove the phone is set up correctly before saving (up to 3 tries)

    for _ in range(3):
        typed_code = input("Enter the 6-digits code your app shows, to confirm.")
        matching_slot = find_matching_time_slot(secret_key, typed_code)
        if matching_slot is not None:
            break
        print("❌ The code did not match.use the NEWEST entry in your app")

    else:
        raise ValueError("Code did not match 3 times, so the account was not created")
    
    accounts_record["last_used_slot"] = matching_slot
    accounts[username] = accounts_record
    save_accounts(accounts, accounts_file)

    print(f"\n 🔑 Backup codes. Save thse somewhere safe: each works ONCE")
    for backup_code in backup_codes:
        print("  ", backup_code)
    print(f"\n ✅ Account '{username}' created with 2FA")

if __name__ == "__main__":
    main()