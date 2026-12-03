from __future__ import annotations
import requests
from requests.adapters import HTTPAdapter
import urllib3

urllib3.disable_warnings()


class Requester:
    def __init__(
        self,
        timeout: int = 8,
        max_workers: int = 20,
        headers: dict | None = None,
        cookies: dict | None = None,
    ):
        self.timeout = timeout
        self.session = requests.Session()

        adapter = HTTPAdapter(pool_connections=max_workers, pool_maxsize=max_workers)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

        self.session.headers.update({
            "User-Agent": "ScannerP16/0.1 | Trust Nothing"
        })
        if headers:
            self.session.headers.update(headers)
        if cookies:
            self.session.cookies.update(cookies)

    def send(
        self, method: str, url: str, allow_redirects: bool = False, **kwargs
    ) -> requests.Response | None:
        try:
            return self.session.request(
                method=method.upper(),
                url=url,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
                verify=False,
                **kwargs,
            )
        except requests.RequestException:
            return None

    def get(self, url: str, allow_redirects: bool = False, **kwargs) -> requests.Response | None:
        return self.send("GET", url, allow_redirects=allow_redirects, **kwargs)

    def post(self, url: str, allow_redirects: bool = False, **kwargs) -> requests.Response | None:
        return self.send("POST", url, allow_redirects=allow_redirects, **kwargs)
