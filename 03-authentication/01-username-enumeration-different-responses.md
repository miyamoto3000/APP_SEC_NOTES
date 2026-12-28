# Username Enumeration via Different Responses

- **Source:** PortSwigger Web Security Academy (Apprentice)
- **CWE:** CWE-204 (Observable Response Discrepancy) / CWE-200 (Exposure of Sensitive Information)
- **OWASP:** A07:2021 – Identification and Authentication Failures

## 1. Vulnerability Summary
The login endpoint returns distinct error messages depending on whether the username exists or the password is wrong (`"Invalid username"` vs. `"Incorrect password"`). This discrepancy allows an attacker to enumerate valid usernames using automated tools (Burp Intruder) before launching a targeted password brute-force attack.

## 2. Proof of Concept (Burp Suite Intruder – Community Edition)

### Phase 1: Enumerate Valid Username
1. Submit a dummy login request in Burp's built-in browser (e.g., `username=test&password=test`).
2. In **Proxy → HTTP history**, right-click `POST /login` and click **Send to Intruder** (`Ctrl + I`).
3. Under **Intruder → Positions**:
   - Set **Attack type** to **Sniper**.
   - Highlight only the username value and click **Add §**:
     ```http
     username=§test§&password=test
     ```
4. Under **Intruder → Payloads**:
   - Keep **Payload type** as **Simple list**.
   - Paste the **Candidate usernames** wordlist.
5. Click **Start attack**.
6. Wait for the attack to finish and click the **Length** column header to sort:
   - All requests return status code **`200`**.
   - **1** row will have a slightly different response **Length** (a few bytes longer/shorter).
   - Inspect that row's **Response** tab to confirm it says **`Incorrect password`** instead of `Invalid username`.

### Phase 2: Brute-Force the Password
1. Return to **Intruder → Positions**, replace the username with the valid username discovered in Phase 1, and move the `§` markers to the password:
   ```http
   username=<valid-username>&password=§test§
   ```
2. Under **Intruder → Payloads**, click **Clear** and paste the **Candidate passwords** wordlist.
3. Click **Start attack**.
4. Sort results by the **Status code** column header (not `Length`):
   - Failed attempts return **`200 OK`**.
   - The valid password returns **`302 Found`** with `Location: /my-account`.
5. Log in via the browser using the valid username and password to solve the lab.

## 3. Root Cause & AppSec Takeaway
- **Observable Response Discrepancy:** Telling an attacker *which* part of the credentials failed cuts their brute-force effort dramatically by letting them split the attack into two smaller steps (enumerate users first, then crack passwords only for valid accounts).
- **Length vs. Status Code in Burp Intruder:** When testing login flows, use **Length** (or `Grep - Match`) to detect subtle message differences on `200` responses, and **Status code (`302`)** to spot successful authentication redirects.

## 4. Impact
- **Account Enumeration:** Attackers can harvest a list of valid usernames/emails registered on the platform.
- **Targeted Credential Stuffing & Brute Force:** Valid accounts can be targeted directly with password spraying or credential stuffing attacks.

## 5. Secure Remediation

### Principle: Generic Errors + Consistent Timing + Rate Limiting
1. Always return the **exact same generic error message** (and HTTP status code) for both non-existent usernames and incorrect passwords.
2. Perform a dummy password hash comparison when a user is not found to prevent timing-based enumeration.
3. Enforce rate limiting, account lockout/backoff, and MFA on login endpoints.

**Java (Spring Boot / Spring Security):**
```java
@PostMapping("/login")
public ResponseEntity<?> login(@RequestBody LoginRequest request) {
    User user = userRepository.findByUsername(request.getUsername()).orElse(null);

    // Prevent timing discrepancy by verifying against a dummy hash if user is null
    String hashToCheck = (user != null) ? user.getPasswordHash() : DUMMY_BCRYPT_HASH;
    boolean passwordMatches = passwordEncoder.matches(request.getPassword(), hashToCheck);

    if (user == null || !passwordMatches) {
        return ResponseEntity
            .status(HttpStatus.UNAUTHORIZED)
            .body(Map.of("error", "Invalid username or password"));
    }

    String token = jwtService.generateToken(user);
    return ResponseEntity.ok(Map.of("token", token));
}
```

**Python (FastAPI):**
```python
from fastapi import HTTPException, status
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
DUMMY_HASH = pwd_context.hash("dummy-password-for-timing-parity")

@app.post("/login")
def login(payload: LoginRequest):
    user = user_repo.get_by_username(payload.username)
    hash_to_check = user.password_hash if user else DUMMY_HASH
    password_ok = pwd_context.verify(payload.password, hash_to_check)

    if not user or not password_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    return {"access_token": create_jwt(user.id), "token_type": "bearer"}
```