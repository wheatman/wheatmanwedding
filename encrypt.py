#!/usr/bin/env python3

import base64
import csv
import getpass
import hashlib
import json
import mimetypes
import os
import re
from pathlib import Path

from bs4 import BeautifulSoup
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SOURCE_DIR = Path("private")
GUESTS_FILE = SOURCE_DIR / "guests.csv"
WEDDING_HTML = SOURCE_DIR / "wedding.html"
OUTPUT_FILE = Path("encrypted-site.json")

PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16
NONCE_SIZE = 12

# These are the only two guest-facing HTML documents generated.
GUEST_PAGES = {
    "standard": "wedding-standard.html",
    "rehearsal": "wedding-rehearsal.html",
}


# ---------------------------------------------------------------------------
# Encryption helpers
# ---------------------------------------------------------------------------

def base64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=32,
    )


def encrypt_file(data: bytes, key: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, data, None)
    return nonce, ciphertext


def get_mime_type(path: Path) -> str:
    mime_type, _ = mimetypes.guess_type(path)
    return mime_type or "application/octet-stream"


def encrypt_into(
    encrypted_files: dict,
    relative_path: str,
    data: bytes,
    key: bytes,
    mime_type: str,
) -> None:
    print(f"Encrypting {relative_path}...")
    nonce, ciphertext = encrypt_file(data, key)
    encrypted_files[relative_path] = {
        "mime": mime_type,
        "nonce": base64_encode(nonce),
        "ciphertext": base64_encode(ciphertext),
    }


# ---------------------------------------------------------------------------
# Guest CSV
# ---------------------------------------------------------------------------

def parse_tags(value: str) -> set[str]:
    if not value:
        return set()
    return {
        tag.strip().lower()
        for tag in re.split(r"[,;]", value)
        if tag.strip()
    }


def load_guests() -> list[dict]:
    if not GUESTS_FILE.exists():
        raise SystemExit(f"ERROR: Guest CSV does not exist: {GUESTS_FILE}")

    guests = []
    seen_names = set()

    with GUESTS_FILE.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        if not reader.fieldnames or not {"name", "tags"}.issubset(reader.fieldnames):
            raise SystemExit("ERROR: guests.csv must have columns named 'name' and 'tags'.")

        for row_number, row in enumerate(reader, start=2):
            name = (row.get("name") or "").strip()
            tags = parse_tags(row.get("tags") or "")

            if not name:
                raise SystemExit(f"ERROR: Missing guest name on CSV row {row_number}.")

            name_key = name.casefold()
            if name_key in seen_names:
                raise SystemExit(f"ERROR: Duplicate guest name: {name}")

            seen_names.add(name_key)
            guests.append({"name": name, "tags": tags})

    if not guests:
        raise SystemExit("ERROR: No guests found in guests.csv.")

    return guests


# ---------------------------------------------------------------------------
# Build the two shared HTML variants
# ---------------------------------------------------------------------------

def generate_guest_html(original_html: str, is_rehearsal: bool) -> bytes:
    soup = BeautifulSoup(original_html, "html.parser")
    guest_tags = {"rehearsal"} if is_rehearsal else set()

    # Keep/remove elements according to the binary rehearsal distinction.
    # data-guests="rehearsal" appears only in the rehearsal version.
    # data-exclude-guests="rehearsal" appears only in the standard version.
    tagged_elements = list(soup.find_all(attrs={"data-guests": True}))
    tagged_elements += list(soup.find_all(attrs={"data-exclude-guests": True}))

    for element in tagged_elements:
        allowed_tags = parse_tags(element.get("data-guests", ""))
        excluded_tags = parse_tags(element.get("data-exclude-guests", ""))

        if allowed_tags and not (allowed_tags & guest_tags):
            element.decompose()
            continue

        if excluded_tags & guest_tags:
            element.decompose()
            continue

        element.attrs.pop("data-guests", None)
        element.attrs.pop("data-exclude-guests", None)

    version_name = "rehearsal" if is_rehearsal else "standard"
    print(f"  Generated {version_name} page.")
    return str(soup).encode("utf-8")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    if not SOURCE_DIR.is_dir():
        raise SystemExit(f"ERROR: Source directory does not exist: {SOURCE_DIR}")
    if not WEDDING_HTML.is_file():
        raise SystemExit(f"ERROR: Wedding HTML does not exist: {WEDDING_HTML}")

    guests = load_guests()
    rehearsal_count = sum("rehearsal" in guest["tags"] for guest in guests)
    print(f"Found {len(guests)} guest(s): {rehearsal_count} rehearsal invite(s).")

    password = getpass.getpass("Website password: ")
    confirmation = getpass.getpass("Confirm website password: ")
    if not password:
        raise SystemExit("ERROR: Password cannot be empty.")
    if password != confirmation:
        raise SystemExit("ERROR: Passwords do not match.")

    print("\nGenerating encryption key...")
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    encrypted_files = {}

    original_html = WEDDING_HTML.read_text(encoding="utf-8")
    print("\nGenerating the two shared wedding pages...")
    for page_type, filename in GUEST_PAGES.items():
        page_html = generate_guest_html(
            original_html,
            is_rehearsal=(page_type == "rehearsal"),
        )
        encrypt_into(
            encrypted_files,
            filename,
            page_html,
            key,
            "text/html",
        )

    print("\nEncrypting the guest list and shared website files...")
    files = sorted(
        path for path in SOURCE_DIR.rglob("*")
        if path.is_file()
        and path != WEDDING_HTML
        and ".git" not in path.relative_to(SOURCE_DIR).parts
        and "__pycache__" not in path.relative_to(SOURCE_DIR).parts
    )

    for path in files:
        relative_path = path.relative_to(SOURCE_DIR).as_posix()
        encrypt_into(
            encrypted_files,
            relative_path,
            path.read_bytes(),
            key,
            get_mime_type(path),
        )

    site = {
        "version": 4,
        "kdf": "PBKDF2-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": base64_encode(salt),
        "guest_pages": GUEST_PAGES,
        "files": encrypted_files,
    }

    print(f"\nWriting {OUTPUT_FILE}...")
    # Compact JSON avoids unnecessary whitespace in the deployed manifest.
    OUTPUT_FILE.write_text(
        json.dumps(site, separators=(",", ":")),
        encoding="utf-8",
    )

    print("\nDone!")
    print(f"Encrypted site: {OUTPUT_FILE}")
    print(f"Guests: {len(guests)}")
    print(f"Encrypted files: {len(encrypted_files)}")
    print("Generated exactly two shared HTML pages (standard and rehearsal).")
    print("The original private files were not modified.")
    print("Keep plaintext files and guests.csv out of the public repository.")


if __name__ == "__main__":
    main()
