# Unprotected Admin Functionality with Unpredictable URL

- **Source:** PortSwigger Web Security Academy (Apprentice)
- **CWE:** CWE-284 (Improper Access Control) / CWE-200 (Exposure of Sensitive Information)
- **OWASP:** A01:2021 – Broken Access Control

## 1. Vulnerability Summary
The application attempts to protect its administrative panel by giving it an unpredictable URL (`/admin-<random>`) and hiding the UI link behind a client-side JavaScript check (`var isAdmin = false;`). Because the URL is still sent to unprivileged users in the HTML source and the backend lacks server-side role enforcement, any user can discover the path and perform administrative actions.

## 2. Proof of Concept (Burp Suite / Browser)
1. **Reconnaissance:** Viewed the HTML page source (`Ctrl + U` or Burp **Proxy → HTTP history**) of the homepage and searched for `admin`.
2. **Leaked Endpoint in Client-Side JS:**
   ```javascript
   var isAdmin = false;
   if (isAdmin) {
       var topLinksTag = document.getElementsByClassName("top-links")[0];
       var adminPanelTag = document.createElement('a');
       adminPanelTag.setAttribute('href', '/admin-XXXXXX');
       adminPanelTag.innerText = 'Admin panel';
       topLinksTag.append(adminPanelTag);
   }
   ```
3. **Direct Access & Exploitation:** Navigated directly to `/admin-XXXXXX` in the browser without admin privileges and deleted the target user (`carlos`).

## 3. Root Cause & AppSec Takeaway
- **Client-Side Checks Are Not Security:** Hiding a button or link in JavaScript (`isAdmin = false`) only alters the UI in the user's browser. It does not restrict access to the underlying route.
- **Unpredictable URLs Are Not Access Control:** "Security through obscurity" fails the moment the route is exposed in client-side code, source maps, browser history, or server logs.

## 4. Impact
- **Privilege Escalation / Full Admin Compromise:** Any unauthenticated or low-privileged user who inspects the page source gains access to sensitive administrative functionality, such as deleting accounts or modifying system data.

## 5. Secure Remediation

### Principle: Never Leak Privileged Routes + Enforce Server-Side RBAC
1. Only render or transmit administrative route references to authenticated administrators.
2. Enforce strict server-side authorization checks on every privileged endpoint regardless of how obscure the URL is.

**Java (Spring Boot / Spring Security):**
```java
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
    return http
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/admin-*/**", "/api/admin/**").hasRole("ADMIN")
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

@app.delete("/admin-{panel_id}/delete/{username}")
def delete_user(panel_id: str, username: str, admin: User = Depends(require_admin)):
    # Perform deletion safely
    ...
```