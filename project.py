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

ISSUER = "RAJENDRAN ESHWARAN" # display name in authenticator app
DB_FILE = "users.json" # account saved place
LOCK_SECONDS = 300 # lockout timer
BACKUP_COUNT = 8 # backup code count 
MAX_FAILURES = 5 # max attempt count
BACKUP_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"

def main():
    parser = argparse.ArgumentParser(description= "Secure login with 2FA")
   # parser.add_argument("--db", default=DB_FILE, help="user database file")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("signup", help="create an account").add_argument("username")
    sub.add_parser("login", help="log in to an account").add_argument("username")

    code = sub.add_parser("code", help="show live codes (acts as the phone app)")
    code.add_argument("secret")
    code.add_argument("--once", action="store_true", help="print one code & exit")

    check = sub.add_parser("verify", help="check one code agains secret")
    check.add_argument("secret")
    check.add_argument("code")

    args = parser.parse_args()

    try:
        if args.command == "signup":
            secrets = generate_secret()
            show_qr(provisioning_uri(secrets, args.username))
            print(f"[singup] new secret for {args.username} : {secrets}")
            username = args.username.lower()

            if not validate_username(username):
                raise ValueError("username must be 3-20 letters, digits or underscore")
            password = getpass.getpass("Choose a password")
            problems = validate_password(password)
            if problems:
                raise ValueError("Weak password: needs" + ",".join(problems))
            if getpass.getpass("Repeat Password: ") != password:
                raise ValueError("Passwords do not match")
            salt, digets = hash_password(password)
            print(f"\n test salt: { salt}")
            print(f"\n test hash: { digets[:32]}...")
           
        elif args.command == "login":
            print(f"[login] would log in: {args.username}")
        elif args.command == "code":
           # key = decode_secret(args.secret)
          #  print(f"[code] secret is valid {len(key)} : bytes")
          #  print(f"[code] current code: {time_otp(args.secret)}")
            run_code(args.secret, args.once)
        else:
            ok = verify(args.secret, args.code)
            print("✅ Valide Code" if ok else "❌ Invalid code")
            sys.exit(0 if ok else 1)
    except ValueError as error:
        sys.exit(f"Erorr {error}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\n Cancelled")

def generate_secret(length=20):
    """Return a random base32 secret (20 bytes =160 bits)."""
    random_bytes = secrets.token_bytes(length)
    return base64.b32encode(random_bytes).decode().rstrip("=")

def decode_secret(secret):
    """Turn a base32 secret back into bytes. Raise ValueRrror if its invalid."""
    cleaned = secret.replace(" ", "").upper()
    if not cleaned:
        raise ValueError("secret key is empty")
    cleaned += "=" * (-len(cleaned) % 8)
    try:
        return base64.b32decode(cleaned)
    except Exception:
        raise ValueError("secret is not valid Base32")

def hmac_otp(secret, counter, digits=6, algorithm="sha1"):
    """RFC 4226: trun a secret + counter into a one-time code."""
    key = decode_secret(secret)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, algorithm).digest()
    offset = digest[-1] & 0x0F
    chunk = digest[offset:offset + 4]
    number = struct.unpack(">I", chunk)[0] & 0x7FFFFFFF
    return str(number % 10 ** digits).zfill(digits)

def time_otp(secret, at=None, step=30, digits=6, algorithm="sha1"):
    """RFC 6238: HOTP wher the counter is current 30-second time slot."""
    if at is None:
        at = time.time()
    counter = int(at) // step
    return hmac_otp(secret, counter, digits, algorithm)

def clean_code(code):
    """Accept codes typed the way apps display them, eg '423 883'."""
    return code.replace(" ", "").replace("-", "").strip()


def find_step(secret, code, at=None, window=1, step=30):
    """
    Return the 30-second slot a code belongs to, allowing window slots of 
    clock drift either side, or None ifit doesn't match 
    """
    if at is None:
        at = time.time()
    code = clean_code(code)
    if not re.fullmatch(r"\d{6}", code):
        return None
    current = int(at) // step

    for s in range(current - window, current + window + 1):
        if hmac.compare_digest(hmac_otp(secret, s), code):
            return s
        return None
    
def verify(secret, code, at=None, window=1):
    """ True if the code is valid right now"""
    return find_step(secret, code, at, window) is not None

def run_code(secret, once=False):
    """Show the current code with a live countdown, like a authenticator app."""
    try:
        while True:
            now = time.time()
            left = 30 - int(now) % 30
            bar = "█" * left + "" * (30 - left)
            print(f" \r {time_otp(secret, now)} {bar} {left:2d}s ", end="", flush=True)
            if once:
                print()
                return
            time.sleep(1)
    except KeyboardInterrupt:
        print()

def provisioning_uri(secret, account, issuer = ISSUER):
    """Build the otpaith:// link that authenticator apps read from a QR code"""
    label = quote(f"{issuer}:{account}")
    params = urlencode({
        "secret": secret,
        "issuer": issuer,
        "algorothm": "SHA1",
        "digits": 6,
        "peroid": 30,
    })
    return f"otpauth://totp/{label}?{params}"

def show_qr(text):
    """Draw a QR code for text in the terminal"""
    qr = qrcode.QRCode(border=1)
    qr.add_data(text)
    qr.print_ascii(invert=True)

def validate_username(username):
    """3-20 characters: lowercase letters, digits or underscores"""
    return re.fullmatch(r"[a-z0-9_]{3,20}", username)

def validate_password(password):
    """Return a list of problems with the password"""
    problems = []
    if len(password) < 8:
        problems.append("at least 8 characters")
    if not re.search(r"[A-Za-z]", password):
        problems.append("at least one letter")
    if not re.search(r"\d", password):
        problems.append("at least one digit")
    return problems
    
def hash_password(password, salt=None):
    """Salted scrpt hash. REturns (sal_hex, has_hex)"""
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex(), digest.hex()

def check_password(password, salt_hex, hash_hex):
    """Has the attempt with the stored sal and compare in constant time"""
    _, digest = hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(digest, hash_hex)

if __name__ == "__main__":
    main()
