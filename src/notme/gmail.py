"""Gmail over REST, with this tool's own OAuth login for each mailbox."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
import urllib.parse
import webbrowser
from collections.abc import Callable
from email.utils import getaddresses
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx

from . import NotmeError, config
from .http import ApiError, send
from .message import same_mailbox

API = "https://gmail.googleapis.com/gmail/v1/users/me/"
AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105
READ_ONLY = "https://www.googleapis.com/auth/gmail.readonly"
MODIFY = "https://www.googleapis.com/auth/gmail.modify"


def token_path(address: str) -> Path:
    return config.state_dir() / "tokens" / f"{urllib.parse.quote(address, safe='@.+')}.json"


def parse_client(text: str) -> tuple[str, str]:
    """Read the desktop-app client JSON that Google Cloud lets you download."""
    try:
        client = json.loads(text)["installed"]
        return client["client_id"], client["client_secret"]
    except (ValueError, KeyError, TypeError) as exc:
        raise NotmeError("google.client is not a desktop-app OAuth client JSON") from exc


def _is_rate_limit(response: httpx.Response) -> bool:
    return response.status_code == 403 and "ateLimitExceeded" in response.text


class Gmail:
    def __init__(
        self,
        client: tuple[str, str],
        token: dict[str, Any],
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client
        self._token = token
        self._sleep = sleep
        self._http = httpx.Client(timeout=60, transport=transport)
        self._access = ""
        self._expires = 0.0
        self._lock = threading.Lock()

    @classmethod
    def open(cls, cfg: config.Config, address: str) -> Gmail:
        if cfg.google_client is None:
            raise NotmeError("the config has no [google] client")
        try:
            token = json.loads(token_path(address).read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise NotmeError(f"not logged in; run: notme login {address}") from exc
        return cls(parse_client(cfg.google_client.read()), token)

    @property
    def can_modify(self) -> bool:
        return MODIFY in self._token["scope"].split()

    def _access_token(self) -> str:
        with self._lock:
            if time.monotonic() >= self._expires:
                form = {
                    "client_id": self._client[0],
                    "client_secret": self._client[1],
                    "refresh_token": self._token["refresh_token"],
                    "grant_type": "refresh_token",
                }
                response = send(
                    "Google", lambda: self._http.post(TOKEN_URL, data=form), sleep=self._sleep
                )
                if response.status_code != 200:
                    raise NotmeError("Google no longer accepts this login; run notme login again")
                answer = response.json()
                self._access = answer["access_token"]
                self._expires = time.monotonic() + answer.get("expires_in", 0) - 60
            return self._access

    def _call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        def call() -> httpx.Response:
            headers = {"Authorization": f"Bearer {self._access_token()}"}
            return self._http.request(method, API + path, headers=headers, **kwargs)

        response = send("Gmail", call, retry=_is_rate_limit, sleep=self._sleep)
        if response.status_code == 204:
            return {}
        if response.status_code != 200:
            try:
                detail = response.json()["error"]["message"]
            except (ValueError, KeyError, TypeError):
                detail = "request failed"
            raise ApiError("Gmail", response.status_code, detail)
        return response.json()

    def address(self) -> str:
        return self._call("GET", "profile")["emailAddress"]

    def list(
        self, query: str = "", limit: int | None = None, label: str | None = None
    ) -> list[tuple[str, str]]:
        """(message ID, thread ID) pairs, newest first."""
        found: list[tuple[str, str]] = []
        page = None
        while limit is None or len(found) < limit:
            size = 500 if limit is None else min(500, limit - len(found))
            params: dict[str, Any] = {"q": query, "maxResults": size}
            params |= {"labelIds": label} if label else {}
            params |= {"pageToken": page} if page else {}
            answer = self._call("GET", "messages", params=params)
            found += [(m["id"], m["threadId"]) for m in answer.get("messages", [])]
            page = answer.get("nextPageToken")
            if not page:
                break
        return found

    def ids(self, query: str = "", label: str | None = None) -> set[str]:
        return {message_id for message_id, _ in self.list(query, label=label)}

    def get(self, message_id: str) -> dict[str, Any]:
        return self._call("GET", f"messages/{message_id}", params={"format": "full"})

    def recipients_of(self, message_id: str) -> set[str]:
        """Everybody a sent message went to."""
        params = {"format": "metadata", "metadataHeaders": ["To", "Cc", "Bcc"]}
        raw = self._call("GET", f"messages/{message_id}", params=params)
        values = [h["value"] for h in raw.get("payload", {}).get("headers", [])]
        return {address.lower() for _, address in getaddresses(values) if "@" in address}

    def label_id(self, name: str) -> str:
        for label in self._call("GET", "labels").get("labels", []):
            if label["name"].lower() == name.lower():
                return label["id"]
        return self._call("POST", "labels", json={"name": name})["id"]

    def modify(self, message_ids: list[str], add: list[str], remove: list[str]) -> None:
        """Make the same label change to up to 1,000 messages in one request."""
        body = {"ids": message_ids, "addLabelIds": add, "removeLabelIds": remove}
        self._call("POST", "messages/batchModify", json=body)


def login(cfg: config.Config, address: str, *, allow_changes: bool, port: int = 0) -> None:
    """Desktop OAuth: open the browser, catch the redirect on localhost, store the token."""
    if cfg.google_client is None:
        raise NotmeError("the config has no [google] client")
    client = parse_client(cfg.google_client.read())
    scope = MODIFY if allow_changes else READ_ONLY
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    caught: dict[str, str] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
            ours = secrets.compare_digest(query.get("state", "").encode(), state.encode())
            if ours:
                caught.update(query)
            self.send_response(200 if ours else 404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Done. Go back to notme." if ours else b"Not found.")

        def log_message(self, *args: Any) -> None:
            """Stay quiet: the request line holds the authorization code."""

    with HTTPServer(("127.0.0.1", port), Handler) as server:
        redirect = f"http://127.0.0.1:{server.server_port}"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        url = f"{AUTH_URL}?" + urllib.parse.urlencode(
            {
                "client_id": client[0],
                "redirect_uri": redirect,
                "response_type": "code",
                "scope": scope,
                "state": state,
                "code_challenge": challenge.rstrip(b"=").decode(),
                "code_challenge_method": "S256",
                "access_type": "offline",
                "prompt": "consent",
                "login_hint": address,
            }
        )
        print(f"Approve access for {address} in the browser:\n{url}", flush=True)
        webbrowser.open(url)
        server.timeout = 5
        deadline = time.monotonic() + 1800
        while not caught and time.monotonic() < deadline:
            server.handle_request()
    if "code" not in caught:
        raise NotmeError(f"login was not completed: {caught.get('error', 'timed out')}")
    form = {
        "client_id": client[0],
        "client_secret": client[1],
        "code": caught["code"],
        "code_verifier": verifier,
        "grant_type": "authorization_code",
        "redirect_uri": redirect,
    }
    answer = httpx.post(TOKEN_URL, data=form, timeout=60)
    token = answer.json() if answer.status_code == 200 else {}
    if "refresh_token" not in token:
        raise NotmeError("Google did not complete the login")
    if scope not in token.get("scope", "").split():
        raise NotmeError("Gmail access was not granted; tick its box on the consent page")
    saved = {"refresh_token": token["refresh_token"], "scope": token["scope"]}
    actual = Gmail(client, saved).address()
    if not same_mailbox(actual, address):
        raise NotmeError(f"that login was for {actual}, not {address}; nothing was saved")
    config.write_private(token_path(address), json.dumps(saved))
