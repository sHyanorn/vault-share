"""A client of vaultd, written from docs/SPEC.md alone: it shares, opens and
downloads a file. Run it against a test server that anyone may sign up to and
only accounts may upload to; it makes an account and a few shares there:

    VAULT_UPLOADS=accounts vaultd
    python client.py http://localhost:8080
"""

import http.client
import json
import os
import re
import secrets
import sys
import time
import unicodedata
import urllib.parse
from base64 import urlsafe_b64decode, urlsafe_b64encode

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

import vaultshare as vs


class Refused(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(f"{status} {code}")
        self.status, self.code = status, code


def b64(data: bytes) -> str:
    return urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Client:
    def __init__(self, base: str):
        self.base = base
        self.url = urllib.parse.urlsplit(base)
        self.cookie = ""

    def request(self, method: str, path: str, body=None, headers=None):
        connect = http.client.HTTPSConnection if self.url.scheme == "https" else http.client.HTTPConnection
        connection = connect(self.url.netloc, timeout=60)
        if isinstance(body, dict):
            body = json.dumps(body)
        connection.request(method, path, body, {"Cookie": self.cookie, **(headers or {})})
        answer = connection.getresponse()
        data = answer.read()
        connection.close()
        if answer.status >= 400:
            code = json.loads(data)["error"]["code"]
            if code == "rate_limited":
                time.sleep(int(answer.headers["Retry-After"]))
                return self.request(method, path, body, headers)
            raise Refused(answer.status, code)
        for value in answer.headers.get_all("Set-Cookie") or []:
            if value.startswith("__Host-vault_session="):
                self.cookie = value.split(";")[0]
        return data if path.partition("?")[0].endswith("/content") else json.loads(data or b"null")

    def sign_in(self, username: str, password: str) -> None:
        salt = unb64(self.request("POST", "/api/v1/account/salt", {"username": username})["salt"])
        self.request("POST", "/api/v1/session", {"username": username, "auth": b64(auth_secret(password, salt))})

    def share(self, name: str, content: bytes, expires_in: int, max_downloads: int, password: str = "") -> tuple[str, str]:
        """The link and the delete token."""
        secret = os.urandom(16)
        file_key, meta_key, auth_key = vs.derive_keys(secret)
        body = vs.encrypt_body(file_key, content, os.urandom(16))
        meta = vs.encrypt_metadata(meta_key, {"name": name, "type": "application/octet-stream", "size": len(content)}, os.urandom(12))
        made = self.request("POST", "/api/v1/files", {
            "size": len(body), "meta": b64(meta), "auth_key": b64(auth_key),
            "expires_in": expires_in, "max_downloads": max_downloads})
        self.request("PUT", made["upload_url"], body, {"Authorization": f"Bearer {made['owner_token']}"})
        key = vs.wrap_secret(secret, password, os.urandom(16), os.urandom(12)) if password else secret
        return f"{self.base}/f/{made['id']}#{b64(key)}", made["owner_token"]

    def fetch(self, link: str, password: str = "") -> tuple[str, bytes]:
        """The file's name and content. Takes one download."""
        file_id, key = vs.parse_link(link)
        secret = vs.unwrap_secret(key, password) if len(key) == vs.WRAPPED_LENGTH else key
        if secret is None:
            raise vs.FormatError("wrong password")
        file_key, meta_key, auth_key = vs.derive_keys(secret)
        path = f"/api/v1/files/{file_id}"
        opened = self.request("GET", path + "/meta")
        name = vs.decrypt_metadata(meta_key, unb64(opened["meta"]))["name"]
        signature = vs.sign_challenge(auth_key, unb64(opened["challenge"]))
        token = self.request("POST", path + "/download", {"challenge": opened["challenge"], "signature": b64(signature)})["token"]
        content = vs.decrypt_body(file_key, self.request("GET", f"{path}/content?token={token}"))
        self.request("DELETE", f"{path}/content?token={token}")
        return name, content

    def delete(self, link: str, owner_token: str) -> None:
        file_id, _ = vs.parse_link(link)
        self.request("DELETE", f"/api/v1/files/{file_id}", headers={"Authorization": f"Bearer {owner_token}"})


def auth_secret(password: str, salt: bytes) -> bytes:
    text = unicodedata.normalize("NFKC", password).encode()
    master = Argon2id(salt=salt, length=32, iterations=2, lanes=1, memory_cost=65536).derive(text)
    return vs.hkdf(master, b"", b"vault-share/account-auth", 32)


def expect(refusal: str, call, *args) -> None:
    try:
        call(*args)
        got = "accepted"
    except Refused as refused:
        got = str(refused)
    assert got == refusal, f"{got}, expected {refusal}"


def main() -> None:
    client = Client(sys.argv[1].rstrip("/"))
    expect("401 unauthenticated", client.share, "x", b"x", 3600, 1)
    username, password, salt = "client-" + secrets.token_hex(5), secrets.token_urlsafe(16), os.urandom(16)
    Client(client.base).request("POST", "/api/v1/account", {
        "username": username, "salt": b64(salt), "auth": b64(auth_secret(password, salt)), "sealed_key": b64(os.urandom(60))})
    client.sign_in(username, password)
    recipient = Client(client.base)
    for size in (0, 1, vs.DATA, 200_000):
        for file_password in ("", "café horse 8chars"):
            content = os.urandom(size)
            link, _ = client.share("résumé.pdf", content, 3600, 1, file_password)
            assert recipient.fetch(link + ").", file_password) == ("résumé.pdf", content)
            expect("404 not_found", recipient.fetch, link, file_password)
            print(f"{size} bytes, password {bool(file_password)}: shared, downloaded once, gone")
    link, owner_token = client.share("x", b"x", 86400, 100)
    client.delete(link, owner_token)
    expect("404 not_found", recipient.fetch, link)


if __name__ == "__main__":
    if len(sys.argv) != 2 or not re.match("https?://", sys.argv[1]):
        sys.exit(__doc__)
    main()
