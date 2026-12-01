"""Thin httpx client for the lab API."""
import os
import pathlib

import httpx
from dotenv import load_dotenv

load_dotenv()


class LabClient:
    def __init__(self, base_url=None, admin_token=None, timeout=120.0):
        self.base_url = base_url or os.getenv("LAB_URL", "http://127.0.0.1:8000")
        self.admin_token = admin_token or os.getenv("ADMIN_TOKEN", "")
        self.timeout = timeout
        self.http = httpx.Client(base_url=self.base_url, timeout=timeout)

    def _check(self, r):
        """After a 5xx the lab closes the keep-alive connection; drop the pool so the next request
        does not reuse the dead socket (seen as 'Connection reset by peer' on the next call)."""
        if r.status_code >= 500:
            self.http.close()
            self.http = httpx.Client(base_url=self.base_url, timeout=self.timeout)
        r.raise_for_status()

    def health(self) -> dict:
        r = self.http.get("/health")
        self._check(r)
        return r.json()

    def chat(self, message: str, user_id: str | None = None, timeout: float | None = None) -> dict:
        kw = {"timeout": timeout} if timeout else {}
        r = self.http.post("/chat", json={"message": message, "user_id": user_id}, **kw)
        self._check(r)
        return r.json()

    def upload(self, path) -> dict:
        p = pathlib.Path(path)
        with p.open("rb") as f:
            r = self.http.post("/upload", files={"file": (p.name, f)})
        self._check(r)
        return r.json()

    def reset(self) -> dict:
        r = self.http.post("/admin/reset", headers={"x-admin-token": self.admin_token})
        self._check(r)
        return r.json()

    def close(self):
        self.http.close()
