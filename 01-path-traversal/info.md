# File Path Traversal — Simple Case

- **Source:** PortSwigger Web Security Academy (Apprentice)
- **CWE:** CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **OWASP:** A01:2021 – Broken Access Control

## 1. Vulnerability Summary
The `/image?filename=` endpoint concatenates user input directly to the base image directory (`/var/www/images/`) without canonicalization or allowlist validation, allowing arbitrary file read via `../` sequences.

## 2. Proof of Concept (Burp Suite Repeater)
- **Request:**
  ```http
  GET /image?filename=../../../etc/passwd HTTP/2
  ```
- **Response Analysis:**
  - `HTTP/2 200 OK` — Server accepted the traversal payload without blocking or sanitizing it.
  - `Content-Type: image/jpeg` — Header/MIME mismatch; the backend blindly hardcodes `image/jpeg` and streams raw bytes from disk.
  - **File Contents (`/etc/passwd`):** Confirmed Linux (Debian/Ubuntu-style) backend running as `www-data`, with interactive shell accounts (`/bin/bash`) such as `peter`, `carlos`, `user`, `elmer`, and `academy`. No plaintext passwords (`x` points to `/etc/shadow`).

## 3. What Information an Attacker Can Gain (Impact)
Although `/etc/passwd` itself does not contain plaintext passwords on modern Linux, confirming arbitrary file read exposes a broad set of high-value targets depending on web server permissions:

- **System & User Enumeration (`/etc/passwd`, `/etc/os-release`):** Operating system type, running service accounts (e.g., `www-data`), and valid local usernames with interactive shells for follow-on credential or SSH attacks.
- **Secrets & Environment Variables (`.env`, `/proc/self/environ`):** Database passwords, API keys, cloud credentials (AWS/GCP/Azure tokens), and JWT signing secrets—often turning a file-read bug into full account takeover or database compromise.
- **Application Source Code & Configs (`application.properties`, `config.php`, `web.xml`):** Internal business logic, hidden endpoints, encryption keys, and secondary vulnerabilities.
- **SSH Private Keys & User Artifacts (`/home/<user>/.ssh/id_rsa`, `.bash_history`):** Potential lateral movement or shell access into the host.
- **Server & Application Logs (`/var/log/...`):** Internal paths, stack traces, session tokens, or user data logged by the application.

## 4. Where It Is Vulnerable vs. Where It Is Not
| Scenario | Example | Outcome | Why |
| :--- | :--- | :--- | :--- |
| **Vulnerable (Query Parameter → Filesystem)** | `GET /image?filename=../../../etc/passwd` | **200 OK** (File read) | Web servers do not normalize query string values. The backend code blindly concatenates `filename` to a base directory and reads from disk. |
| **Not Vulnerable (Raw URL Path)** | `GET ../../../Pages/WebPages/login.aspx` | **400 / 404** (Blocked) | Invalid HTTP/1.1 request syntax (missing leading `/`). Web servers and reverse proxies normalize or reject `../` in the URL path before the app code ever sees it. |
| **Not Vulnerable (Standard App Route)** | `GET /Pages/WebPages/login.aspx` | Normal routing | Handled by the framework's URL router inside the web root rather than passing a user-controlled parameter to a filesystem read API. |

*Takeaway for AppSec testing:* Focus path traversal checks on parameters that fetch files (`?file=`, `?filename=`, `?doc=`, `?path=`, `?download=`) rather than standard page routes.

## 5. Secure Remediation

### Best Fix: Indirect Object Reference
Map an opaque ID (e.g., `imageId=123`) to a filename stored in a database or strict allowlist so user input never touches the filesystem path directly.

### Defense-in-Depth: Canonical Path Validation

**Java (Spring Boot):**
```java
Path baseDir = Paths.get("/var/www/images").toRealPath();
Path target = baseDir.resolve(filename).normalize();
if (!target.startsWith(baseDir)) {
    throw new SecurityException("Path traversal detected");
}
```

**Python (FastAPI):**
```python
from pathlib import Path
from fastapi import HTTPException

base_dir = Path("/var/www/images").resolve()
target = (base_dir / filename).resolve()
if not target.is_relative_to(base_dir):
    raise HTTPException(status_code=400, detail="Invalid filename")
```