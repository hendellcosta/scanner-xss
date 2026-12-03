from collections import deque
from urllib.parse import urljoin, urlparse, parse_qs
from bs4 import BeautifulSoup
from scanner.requester import Requester


class Crawler:
    def __init__(self, requester: Requester, base_url: str, max_pages: int = 50):
        self.requester = requester
        self.base_url = base_url.rstrip("/")
        self.target_netloc = urlparse(self.base_url).netloc
        self.max_pages = max_pages

    def is_in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and parsed.netloc == self.target_netloc

    def crawl(self) -> dict:
        visited = set()
        queue = deque([self.base_url])
        discovered_params = []  # List of dicts: {"url": str, "params": dict}
        discovered_forms = []   # List of dicts: {"action": str, "method": str, "inputs": list[str]}

        while queue and len(visited) < self.max_pages:
            current_url = queue.popleft()
            if current_url in visited:
                continue
            visited.add(current_url)

            resp = self.requester.get(current_url, allow_redirects=True)
            if not resp or "text/html" not in resp.headers.get("Content-Type", ""):
                continue

            # Record URLs that already have query parameters (e.g., /product?id=1)
            parsed = urlparse(resp.url)
            if parsed.query:
                params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                discovered_params.append({"url": clean_url, "params": params})

            soup = BeautifulSoup(resp.text, "html.parser")

            # Extract links
            for tag in soup.find_all("a", href=True):
                full_url = urljoin(resp.url, tag["href"]).split("#")[0]
                if self.is_in_scope(full_url) and full_url not in visited:
                    queue.append(full_url)

            # Extract forms and input field names
            for form in soup.find_all("form"):
                action = urljoin(resp.url, form.get("action", ""))
                method = form.get("method", "GET").upper()
                inputs = []
                for inp in form.find_all(["input", "textarea", "select"]):
                    name = inp.get("name")
                    if name and inp.get("type") != "submit":
                        inputs.append(name)
                if inputs and self.is_in_scope(action):
                    discovered_forms.append({
                        "action": action,
                        "method": method,
                        "inputs": inputs,
                    })

        return {
            "visited": list(visited),
            "param_endpoints": discovered_params,
            "forms": discovered_forms,
        }