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


def _apply_auth(auth: dict | None, headers: dict, set_cookie) -> None:
    """Turn an auth dict into default headers and seeded cookies.

    auth = {"bearer": "<token>", "headers": ["Name: value", ...], "cookies": ["name=value", ...]}
    so a scan can run as a logged-in user (an authenticated scan reaches far more of the app).
    """
    if not auth:
        return
    if auth.get("bearer"):
        headers["Authorization"] = "Bearer " + auth["bearer"]
    for h in auth.get("headers", []) or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    for c in auth.get("cookies", []) or []:
        if "=" in c:
            k, v = c.split("=", 1)
            set_cookie(k.strip(), v.strip())


class ClientFetcher:
    """Runs requests against a Flask test client — in-process, no socket."""

    def __init__(self, client, base_url: str = "http://app.local", auth: dict | None = None):
        self.client = client
        self.base_url = base_url
        self.default_headers: dict = {}
        _apply_auth(auth, self.default_headers, self._set_cookie)

    def _set_cookie(self, k: str, v: str) -> None:
        self.client.set_cookie(k, v)

    def _merge(self, headers):
        if not self.default_headers:
            return headers
        merged = dict(self.default_headers)
        if headers:
            merged.update(headers)
        return merged

    def login(self, path, data=None) -> None:
        """Authenticate once; the test client keeps the session cookie for later calls."""
        self.client.post(path, data=data, headers=self._merge(None), follow_redirects=True)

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
        return self._resp(self.client.get(path, query_string=params, headers=self._merge(headers),
                                          follow_redirects=allow_redirects))

    def post(self, path, data=None, json=None, headers=None):
        self._seed_cookies(headers)
        return self._resp(self.client.post(path, data=data, json=json, headers=self._merge(headers)))

    def req(self, method, path, headers=None):
        self._seed_cookies(headers)
        return self._resp(self.client.open(path, method=method, headers=self._merge(headers)))


class RequestsFetcher:
    """Runs real HTTP requests against a URL. Used by `breachgate scan <url>`."""

    def __init__(self, base_url: str, timeout: float = 8.0, auth: dict | None = None):
        import requests
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.s = requests.Session()
        self.s.headers["User-Agent"] = "BreachGate-Scanner/1.0 (+security self-test)"
        _apply_auth(auth, self.s.headers, self.s.cookies.set)

    def login(self, path, data=None) -> None:
        """POST credentials; requests keeps the returned cookies on the session for later calls."""
        self.s.post(self._url(path), data=data, timeout=self.timeout, allow_redirects=True)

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
