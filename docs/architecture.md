# Architecture

## Request flow
1. Browser sends content and a declared content type to `POST /api/analyze`.
2. FastAPI validates the request with Pydantic.
3. The analysis service applies transparent baseline heuristics.
4. The API returns a risk label, heuristic score, findings and limitations.

## Trust boundaries
- User-provided content is untrusted input.
- The service does not visit, resolve, crawl or download submitted URLs.
- The current application does not persist submissions.
- Do not add URL fetching without SSRF protections, DNS/IP validation, redirect controls, timeouts and network isolation.

## Planned ML architecture
A later classifier should be trained and evaluated on documented, legally usable datasets. Report precision, recall, F1, confusion matrix and false-positive rates. Keep the heuristic baseline as an explainable fallback.
