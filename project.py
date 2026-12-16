import argparse
import base64
import hashlib
import sys
import time
import struct
import qrcode
import secrets
import re
import hmac
import json
import getpass

from urllib.parse import quote, urlencode

ISSUER = "RAJENDRAN ESHWARAN" # display name in authenticator app
DB_FILE = "users.json" # account saved place
LOCK_SECONDS = 300 # lockout timer
BACKUP_COUNT = 8 # backup code count 
MAX_FAILURES = 5 # max attempt count
BACKUP_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"

def main():
    parser = argparse.ArgumentParser(description= "Secure login with 2FA")
    parser.add_argument("__db", default=DB_FILE, help="user database file")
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
            run_signup(args.username, args.db)
        elif args.command == "login":
            run_login(args.username, args.db)
        elif args.command == "code":
            run_code(args.secret, args.once)
        else:
            ok = verify(args.secret, args.code)
            print("✅ Valide Code" if ok else "❌ Invalid code")
            sys.exit(0 if ok else 1)
    except ValueError as error:
        sys.exit(f"Erorr {error}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\n Cancelled")


if __name__ == "__main__":
    main()
