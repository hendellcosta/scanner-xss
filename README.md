# SentinelScan

A modular, context-aware web vulnerability scanner built in Python for Application Security testing and DAST automation.

## Architecture

```text
scanner/
├── requester.py        # Connection-pooled HTTP session wrapper with configurable timeouts & retries
├── crawler.py          # Scope-restricted BFS crawler extracting query parameters and HTML forms
└── modules/
    └── xss.py          # Two-stage context-aware Reflected XSS detector with PoC URL generation