# Lab: Basic SSRF Against Another Back-End System

-   **Platform:** PortSwigger Web Security Academy
-   **Category:** Server-Side Request Forgery (SSRF)
-   **Difficulty:** Apprentice
-   **Date:** 2026-12-30

## 1. Objective

Use the stock-check feature to scan the internal `192.168.0.X` network
on port `8080`, locate the hidden admin interface at `/admin`, and
delete the user `carlos`.

## 2. Reconnaissance and Enumeration

-   **Endpoint discovered:** `POST /product/stock`

-   **Parameter of interest:** `stockApi`

-   **Observations:** Clicking **Check stock** sends a full internal URL
    in `stockApi`, for example:

    ``` text
    http://192.168.0.1:8080/product/stock/check?productId=1&storeId=1
    ```

    The private RFC 1918 IP address (`192.168.0.x`) indicates that the
    application communicates with other internal back-end systems on the
    same subnet.

## 3. Exploitation (Burp Suite Proof of Concept)

### Step 1: Intercept the stock-check request

1.  Open a product page.
2.  Click **Check stock**.
3.  Intercept the `POST /product/stock` request in **Burp Suite Proxy**.
4.  Send the request to **Intruder**.

### Step 2: Configure the Intruder payload

Modify the `stockApi` parameter to target the admin interface on the
subnet. Place payload markers around the final IP octet:

``` http
POST /product/stock HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Content-Type: application/x-www-form-urlencoded

stockApi=http://192.168.0.§1§:8080/admin
```

In the **Payloads** tab, configure:

-   **Payload type:** Numbers
-   **From:** `1`
-   **To:** `255`
-   **Step:** `1`

Click **Start attack**. Sort the results by status code and look for the
IP that returns `200 OK`, rather than `500 Internal Server Error` or
`404 Not Found`.

Assume the discovered address is `192.168.0.X`.

### Step 3: Delete the target user

Send the successful request to **Repeater**. Update the path to the
delete endpoint:

``` http
POST /product/stock HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Content-Type: application/x-www-form-urlencoded

stockApi=http://192.168.0.X:8080/admin/delete?username=carlos
```

Send the request. The vulnerable server makes the request to the
internal admin host, causing the `carlos` user to be deleted and
completing the lab.

## 4. Root Cause

The server accepts an arbitrary user-supplied URL in `stockApi` and
fetches it without sufficiently restricting destination hosts, IP
addresses, or ports.

Because the web server is connected to the private network, it can reach
internal hosts such as those in `192.168.0.0/24` that are not directly
accessible from the public internet.

## 5. Remediation (Secure Code)

### Recommended design

Avoid accepting full URLs from the client when the application only
needs an identifier such as `storeId` or `productId`. Instead, accept
the identifier and construct the destination URL on the backend using
trusted configuration.

If fetching a dynamic URL is unavoidable:

-   Use a strict allowlist of permitted hosts and schemes.
-   Validate the parsed hostname and port.
-   Resolve hostnames and reject private, loopback, link-local, and
    other non-public IP ranges.
-   Revalidate resolved addresses and guard against DNS rebinding and
    redirect-based bypasses.
-   Enforce network-level egress restrictions as an additional layer of
    defense.

### Java / Spring Boot example

``` java
import java.net.InetAddress;
import java.net.URI;

public void validateTargetUrl(String rawUrl) throws Exception {
    URI uri = URI.create(rawUrl);

    if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
        throw new IllegalArgumentException("Only valid HTTPS URLs are allowed");
    }

    InetAddress address = InetAddress.getByName(uri.getHost());

    if (address.isLoopbackAddress()
            || address.isSiteLocalAddress()
            || address.isLinkLocalAddress()) {
        throw new IllegalArgumentException(
            "Access to internal/private IP ranges is blocked"
        );
    }
}
```

> **Note:** This is an illustrative starting point, not a complete SSRF
> defense. Production validation should check every resolved IP address,
> account for IPv6 and unusual address representations, restrict ports
> and destinations with an allowlist, and validate each redirect target.
> DNS resolution must also be tied safely to the actual connection to
> reduce DNS-rebinding and time-of-check/time-of-use risks.

### Python / FastAPI example

``` python
import ipaddress
import socket
from urllib.parse import urlparse
from fastapi import HTTPException

def validate_target_url(raw_url: str) -> None:
    parsed = urlparse(raw_url)

    if parsed.scheme != "https" or not parsed.hostname:
        raise HTTPException(
            status_code=400,
            detail="Invalid URL or scheme"
        )

    try:
        resolved_ip = ipaddress.ip_address(
            socket.gethostbyname(parsed.hostname)
        )
    except (socket.gaierror, ValueError):
        raise HTTPException(
            status_code=400,
            detail="Unable to resolve destination host"
        )

    if (
        resolved_ip.is_private
        or resolved_ip.is_loopback
        or resolved_ip.is_link_local
        or resolved_ip.is_reserved
        or resolved_ip.is_unspecified
    ):
        raise HTTPException(
            status_code=400,
            detail="Access to internal/non-public IP ranges is blocked"
        )
```

> **Note:** This is an illustrative starting point. `gethostbyname()`
> checks only an IPv4 address and this snippet does not handle all DNS,
> IPv6, redirect, or connection-rebinding cases. A production
> implementation should validate all resolved addresses and enforce an
> explicit destination allowlist at connection time.

## 6. Key Takeaways

1.  **SSRF is not limited to localhost.** It can allow an attacker to
    reach internal services across private subnets, including
    `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`.
2.  **Internal service discovery:** A vulnerable server can become a
    pivot point for discovering services that are not exposed to the
    public internet.
3.  **Burp Intruder enumeration:** A Numbers payload can test a small
    range of IP addresses when response status codes or lengths reveal
    differences between reachable and unreachable hosts.
4.  **Best design-level fix:** Do not accept complete internal URLs from
    the frontend. Accept an identifier such as `storeId=1` and construct
    the destination URL strictly on the backend.
5.  **Defense in depth:** Combine application-level validation and
    allowlisting with network egress controls.

