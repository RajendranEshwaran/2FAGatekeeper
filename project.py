
"""
2FA-Gatekeeper: secure login with two-factor authentication (2FA)
CS50P Final Project
"""
import argparse
import base64
import sys
import time
import struct
import qrcode
import secrets
import re
import hmac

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
    parser = argparse.ArgumentParser(description="2FA-Gatekeeper: secure login with 2FA")
    commands = parser.add_subparsers(dest="command", required=True)

    qr_command = commands.add_parser("qr", help="Show the QR Code")

    code_command = commands.add_parser("code", help="show live codes (acts as the phone app)")
    code_command.add_argument("secret_key")
    code_command.add_argument("--once", action="store_true", help="print one code and exit")

    verify_command = commands.add_parser("verify", help="check one code against a secret key")
    verify_command.add_argument("secret_key")
    verify_command.add_argument("code")

    user_input = parser.parse_args()

    try:

        if user_input.command == "qr":
            secret_key = create_secret_key()
            print_qr_code(build_authenticator_link(secret_key, "username"))
            print(f"\n Scan with your authenticator app, or enter this secret key: {secret_key}")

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
    cleaned_key += "=" * (-len(cleaned_key) % 8)         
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
    counter_bytes = struct.pack(">Q", counter)                       
    hmac_result = hmac.new(key_bytes, counter_bytes, algorithm).digest()
    start_position = hmac_result[-1] & 0x0F                          
    four_bytes = hmac_result[start_position:start_position + 4]
    big_number = struct.unpack(">I", four_bytes)[0] & 0x7FFFFFFF    
    return str(big_number % 10 ** digits).zfill(digits)  


def generate_time_code(secret_key, timestamp=None, slot_seconds=CODE_LIFETIME_SECONDS,
                       digits=CODE_LENGTH, algorithm="sha1"):
    """Time-OTP (RFC 6238): a counter code where the counter is the current 30-second slot."""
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
# QR code for the Authenticator phone App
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


if __name__ == "__main__":
    main()