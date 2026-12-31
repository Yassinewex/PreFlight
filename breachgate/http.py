"""A thin fetch layer the checks talk to, so the same checks run against a real URL
or against the bundled demo app in-process (no network, deterministic tests).

`Resp` is the small response shape every check sees. Two fetchers provide it:
  RequestsFetcher  — real HTTP, for scanning a running site
  ClientFetcher    — wraps a Werkzeug/Flask test client, for the demo and the tests
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Resp:
    status: int
    headers: dict
    text: str
    url: str = ""

    def header(self, name: str) -> str | None:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return None


class ClientFetcher:
    """Runs requests against a Flask test client — in-process, no socket."""

    def __init__(self, client, base_url: str = "http://app.local"):
        self.client = client
        self.base_url = base_url

    def _resp(self, r) -> Resp:
        return Resp(r.status_code, dict(r.headers), r.get_data(as_text=True))

    def _seed_cookies(self, headers):
        """The test client uses a cookie jar, not the Cookie header — seed it so a
        caller can set a cookie the same way it would against a real server."""
        if not headers:
            return
        cookie = headers.get("Cookie") or headers.get("cookie")
        if not cookie:
            return
        for pair in cookie.split(";"):
            if "=" in pair:
                k, v = pair.strip().split("=", 1)
                self.client.set_cookie(k, v)

    def get(self, path, params=None, headers=None, allow_redirects=False):
        self._seed_cookies(headers)
        return self._resp(self.client.get(path, query_string=params, headers=headers,
                                          follow_redirects=allow_redirects))

    def post(self, path, data=None, json=None, headers=None):
        self._seed_cookies(headers)
        return self._resp(self.client.post(path, data=data, json=json, headers=headers))

    def req(self, method, path, headers=None):
        self._seed_cookies(headers)
        return self._resp(self.client.open(path, method=method, headers=headers))


class RequestsFetcher:
    """Runs real HTTP requests against a URL. Used by `breachgate scan <url>`."""

    def __init__(self, base_url: str, timeout: float = 8.0):
        import requests
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.s = requests.Session()
        self.s.headers["User-Agent"] = "BreachGate-Scanner/1.0 (+security self-test)"

    def _url(self, path: str) -> str:
        return self.base_url + path

    def _resp(self, r) -> Resp:
        return Resp(r.status_code, dict(r.headers), r.text, r.url)

    def get(self, path, params=None, headers=None, allow_redirects=False):
        return self._resp(self.s.get(self._url(path), params=params, headers=headers,
                                     allow_redirects=allow_redirects, timeout=self.timeout))

    def post(self, path, data=None, json=None, headers=None):
        return self._resp(self.s.post(self._url(path), data=data, json=json, headers=headers,
                                      allow_redirects=False, timeout=self.timeout))

    def req(self, method, path, headers=None):
        return self._resp(self.s.request(method, self._url(path), headers=headers,
                                         allow_redirects=False, timeout=self.timeout))
