# User Role Controlled by Request Parameter

- **Source:** PortSwigger Web Security Academy (Apprentice)
- **CWE:** CWE-284 (Improper Access Control) / CWE-472 (External Control of Assumed-Immutable Web Parameter)
- **OWASP:** A01:2021 – Broken Access Control

## 1. Vulnerability Summary
The application determines whether a user has administrative privileges based on a client-controlled cookie (`Admin=false`) rather than looking up the user's role on the server side. Any authenticated user can modify this cookie value to `Admin=true` to gain full access to `/admin`.

## 2. Proof of Concept (Burp Suite Repeater)
1. **Login:** Authenticated with standard low-privileged credentials (`wiener:peter`).
2. **Identify Control:** Intercepted the request in Burp Suite and observed the cookie:
   ```http
   Cookie: session=<session-token>; Admin=false
   ```
3. **Privilege Escalation:** Modified the cookie value in Burp Repeater / Browser DevTools to:
   ```http
   Cookie: session=<session-token>; Admin=true
   ```
4. **Exploitation:** Requested `GET /admin`, gained access to the administrator panel, and deleted the target user (`carlos`).

## 3. Root Cause & AppSec Takeaway
- **Trusting Client-Supplied Authorization State:** Cookies, hidden form fields, query parameters, and request headers are all fully controlled by the user. Storing authorization flags like `Admin=false` or `role=user` in plain client-side cookies allows trivial vertical privilege escalation.
- **Session vs. Authorization:** Authentication identifies *who* the user is (via an opaque, unpredictable session token). Authorization (*what* they are allowed to do) must always be resolved server-side from a trusted data store or cryptographically signed token.

## 4. Impact
- **Vertical Privilege Escalation:** Any low-privileged user can elevate themselves to administrator by flipping a single boolean in their HTTP request.
- **Full Admin Compromise:** Unauthorized access to privileged endpoints, user management, and sensitive configuration data.

## 5. Secure Remediation

### Principle: Server-Side Authorization Only
Never trust role, permission, or privilege flags sent directly in cookies or request parameters. Always derive roles from the server-side session store or database after authenticating the user.

**Java (Spring Boot / Spring Security):**
```java
@DeleteMapping("/admin/delete/{username}")
@PreAuthorize("hasRole('ADMIN')") // Role loaded from server-side SecurityContext/DB, never from a cookie
public ResponseEntity<Void> deleteUser(@PathVariable String username) {
    userService.deleteByUsername(username);
    return ResponseEntity.noContent().build();
}
```

**Python (FastAPI):**
```python
from fastapi import Depends, HTTPException, status

def require_admin(current_user: User = Depends(get_current_user_from_db)):
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required"
        )
    return current_user

@app.delete("/admin/delete/{username}")
def delete_user(username: str, admin: User = Depends(require_admin)):
    user_repo.delete(username)
    return {"status": "deleted"}
```