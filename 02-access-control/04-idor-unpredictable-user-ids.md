# User ID Controlled by Request Parameter, with Unpredictable User IDs

- **Source:** PortSwigger Web Security Academy (Apprentice)
- **CWE:** CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-284 (Improper Access Control)
- **OWASP:** A01:2021 – Broken Access Control

## 1. Vulnerability Summary
The application uses GUIDs/UUIDs instead of sequential integers to identify users on the `/my-account?id=<uuid>` endpoint, attempting to prevent enumeration. However, because it fails to verify that the requested `id` belongs to the authenticated user—and leaks another user's UUID (`carlos`) publicly inside blog post author links—any user can substitute the leaked UUID and access another user's account details (including their API key).

## 2. Proof of Concept (Burp Suite / Browser)
1. **Login:** Authenticated with standard low-privileged credentials (`wiener:peter`).
2. **Baseline Request:** Viewed account page and observed the UUID-based parameter:
   ```http
   GET /my-account?id=<wiener-uuid> HTTP/2
   ```
3. **UUID Reconnaissance:** Browsed the public blog posts, located a post authored by `carlos`, and inspected the author link URL:
   ```text
   /blogs?userId=<carlos-uuid>
   ```
4. **Exploitation (Horizontal Privilege Escalation / IDOR):** Replaced the `id` query parameter with `carlos`'s UUID in Burp Repeater or the browser:
   ```http
   GET /my-account?id=<carlos-uuid> HTTP/2
   ```
   The server returned `carlos`'s full account page and exposed their API key.

## 3. Root Cause & AppSec Takeaway
- **UUIDs Are Not Access Control:** Replacing auto-increment IDs (`id=123`) with UUIDs stops blind brute-forcing, *not* authorization bypasses. If a UUID leaks anywhere in the application (public profiles, blog posts, comments, URLs, logs, or API responses), the endpoint is immediately exploitable.
- **Always Derive Identity from the Session:** Never trust a user-supplied `id` parameter to decide *whose* account data to fetch for a "my account" view.

## 4. Impact
- **Horizontal Privilege Escalation (IDOR / BOLA):** Any authenticated user can read another user's private profile data and steal sensitive tokens such as API keys.

## 5. Secure Remediation

### Principle: Session-Derived Identity + Ownership Check
1. For self-service endpoints like `/my-account`, remove the `id` query parameter completely and load data strictly from the authenticated session (`current_user.id`).
2. When an object ID parameter *is* genuinely required (e.g., `/orders/{orderId}`), verify server-side that the authenticated user owns the resource before returning it.

**Java (Spring Boot / Spring Security):**
```java
@GetMapping("/my-account")
public ResponseEntity<AccountResponse> getMyAccount(@AuthenticationPrincipal UserPrincipal currentUser) {
    // Always fetch strictly using the authenticated session's user ID
    Account account = accountService.findByUserId(currentUser.getId());
    return ResponseEntity.ok(AccountResponse.from(account));
}
```

**Python (FastAPI):**
```python
from fastapi import Depends, HTTPException, status

@app.get("/my-account")
def get_my_account(current_user: User = Depends(get_current_user)):
    # Never accept a client-supplied user_id for the caller's own account
    return account_repo.get_by_user_id(current_user.id)
```
