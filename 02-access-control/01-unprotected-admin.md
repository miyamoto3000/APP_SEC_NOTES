# Unprotected Admin Functionality

- **Source:** PortSwigger Web Security Academy (Apprentice)
- **CWE:** CWE-284 (Improper Access Control) / CWE-306 (Missing Authentication for Critical Function)
- **OWASP:** A01:2021 – Broken Access Control

## 1. Vulnerability Summary
The application hides its administrative interface at an obscure URL (`/administrator-panel`) listed in `/robots.txt` instead of enforcing server-side authentication and role-based access control (RBAC). Any unauthenticated user who discovers the path can access the panel and perform privileged actions (e.g., deleting user accounts).

## 2. Proof of Concept (Burp Suite / Browser)
1. **Reconnaissance:** Requested `/robots.txt`:
   ```http
   GET /robots.txt HTTP/2
   ```
   **Response:**
   ```text
   User-agent: *
   Disallow: /administrator-panel
   ```
2. **Direct Access:** Navigated directly to `/administrator-panel` without logging in or possessing an admin session cookie.
3. **Exploitation:** Accessed the full admin dashboard and deleted the target user (`carlos`).

## 3. Why `robots.txt` Leaks Endpoints (and Where Else to Look)
`robots.txt` is a **publicly accessible text file** meant to instruct search engine crawlers (like Googlebot) which paths not to index—it is **not** a security boundary. In real-world assessments, hidden or admin routes commonly leak via:
- `/robots.txt` and `/sitemap.xml`
- Client-side JavaScript bundles (`.js`) and HTML comments
- Exposed API specs (`/swagger-ui.html`, `/openapi.json`) or metadata (`/.well-known/`)
- Predictable naming patterns discovered via directory fuzzing (`ffuf`, `gobuster`, Burp Intruder)

## 4. Impact
- **Full Administrative Compromise:** Unauthenticated attackers can create, modify, or delete user accounts, alter application settings, or exfiltrate sensitive data.
- **Security Through Obscurity Failure:** Even if `/administrator-panel` were removed from `robots.txt`, the endpoint remains completely vulnerable because the backend never verifies identity or privileges.

## 5. Secure Remediation

### Principle: Deny-by-Default Server-Side Authorization
Never rely on hidden URLs, UI hiding, or `robots.txt` for access control. Enforce authentication and role verification on **every** privileged endpoint on the backend.

**Java (Spring Boot / Spring Security):**
```java
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
    return http
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/administrator-panel/**", "/api/admin/**").hasRole("ADMIN")
            .anyRequest().authenticated()
        )
        .build();
}
```

**Python (FastAPI):**
```python
from fastapi import Depends, HTTPException, status

def require_admin(current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required"
        )
    return current_user

@app.delete("/administrator-panel/delete/{username}")
def delete_user(username: str, admin: User = Depends(require_admin)):
    # Perform deletion safely
    ...
```