
# Remote Code Execution via Web Shell Upload

- **Platform:** PortSwigger Web Security Academy
- **Module:** Server-Side Vulnerabilities → File Upload Vulnerabilities
- **Lab:** Remote code execution via web shell upload
- **Difficulty:** Apprentice
- **Tool:** Burp Suite Community Edition
- **Date:** 2026-12-31
- **Status:** Completed / In Progress

---

## 1. Vulnerability Summary

Remote Code Execution (RCE) via web shell upload occurs when an application allows an attacker to upload a malicious server-side script, such as a PHP file, and the web server executes that file when accessed.

In this lab, the application provides an avatar upload functionality but does not properly validate uploaded file types.

An attacker can upload a PHP file instead of a legitimate image. Because the uploaded file is stored in a directory where PHP execution is enabled, requesting the uploaded file causes the server to execute the PHP code.

### Vulnerability Flow

1. Attacker uploads a malicious PHP file.
2. Application accepts and stores the file.
3. Uploaded file is accessible through a web URL.
4. Attacker sends a GET request to the uploaded PHP file.
5. Server interprets and executes the PHP code.
6. The result is returned in the HTTP response.

**Important:** File upload does not automatically mean RCE. Server-side execution must also be possible.

---

## 2. CWE and OWASP Mapping

| Reference | Description |
|---|---|
| CWE-434 | Unrestricted Upload of File with Dangerous Type |
| CWE-94 | Improper Control of Generation of Code |
| OWASP A04:2021 | Insecure Design |
| OWASP A05:2021 | Security Misconfiguration |

References:

- https://cwe.mitre.org/data/definitions/434.html
- https://cwe.mitre.org/data/definitions/94.html
- https://owasp.org/Top10/A04_2021-Insecure_Design/
- https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

---

## 3. Lab Objective

Exploit an unrestricted file upload vulnerability to upload a PHP web shell and retrieve the contents of a sensitive file from the server.

The target file in this lab is:

`/home/carlos/secret`

The objective is to retrieve its contents and submit the secret to PortSwigger to complete the lab.

---

## 4. Tools and Environment

- PortSwigger Web Security Academy
- Burp Suite Community Edition
- Burp Proxy
- Burp Repeater
- Browser
- PHP file

### Lab Credentials

| Field | Value |
|---|---|
| Username | wiener |
| Password | peter |

Use the credentials supplied by the lab if they differ.

---

## 5. Proof of Concept — Burp Suite Walkthrough

### Step 1: Start the Lab

1. Open PortSwigger Web Security Academy.
2. Navigate to File Upload Vulnerabilities.
3. Open Remote code execution via web shell upload.
4. Click Access the lab.
5. Open Burp Suite.

### Step 2: Configure Burp Suite

1. Open Burp Suite Community Edition.
2. Navigate to Proxy → Intercept.
3. Turn Intercept OFF.
4. Open Proxy → HTTP history.
5. Use Burp's built-in browser or configure your browser to use Burp Proxy.

Default proxy:

`127.0.0.1:8080`

### Step 3: Login to the Application

1. Open the lab website.
2. Login using the lab credentials.
3. Navigate to My Account.
4. Locate the avatar upload functionality.

### Step 4: Understand the Normal Upload Request

Before uploading the PHP file, upload a normal image.

In Burp:

1. Navigate to Proxy → HTTP history.
2. Find the avatar upload request.
3. Identify the POST request.

Typical endpoint:

`POST /my-account/avatar`

The request generally uses:

`Content-Type: multipart/form-data`

**What happens behind the scenes?**

The browser sends the selected file to the backend using a multipart HTTP request.

The application processes the request and stores the uploaded file on the server.

A separate GET request is normally used to retrieve the uploaded avatar.

### Step 5: Create the PHP Web Shell

Create a file named:

`exploit.php`

Add the following PHP code:

```php
<?php
echo file_get_contents('/home/carlos/secret');
?>
```

#### Understanding the Code

| PHP Function | Purpose |
|---|---|
| `<?php` | Starts PHP code |
| `echo` | Displays output |
| `file_get_contents()` | Reads the contents of a file |
| `/home/carlos/secret` | Lab-specific target file |
| `?>` | Ends PHP code |

This proof of concept reads the designated lab file rather than accepting arbitrary commands.

### Step 6: Upload the PHP File

1. Return to the browser.
2. Navigate to My Account.
3. Select the avatar upload option.
4. Choose `exploit.php`.
5. Click Upload.

Observe the result.

The application accepts the PHP file because it does not properly restrict the uploaded file type.

**Security observation:**

The application expects an image but accepts executable server-side content.

### Step 7: Identify the Uploaded File Path

Return to:

Burp Suite → Proxy → HTTP history.

Find the request responsible for retrieving the uploaded avatar.

The typical lab storage path is:

`/files/avatars/`

The uploaded PHP file should be accessible through a URL similar to:

`/files/avatars/exploit.php`

Use the actual path observed in your lab if it differs.

### Step 8: Send the GET Request to Repeater

1. In HTTP history, locate the GET request for the uploaded file.
2. Right-click the request.
3. Select Send to Repeater.
4. Open the Repeater tab.

Modify the request path to:

```http
GET /files/avatars/exploit.php HTTP/1.1
Host: YOUR-LAB-HOST
```

Preserve the original session cookie and other necessary headers.

Click Send.

### Step 9: Analyse the Server Response

Inspect the response body in Burp Repeater.

If successful, the response should contain the contents of:

`/home/carlos/secret`

The output will be a unique secret string.

#### What Happened Behind the Scenes?

1. Burp sends a GET request for the uploaded PHP file.
2. The web server locates the file.
3. The server processes the file using the PHP interpreter.
4. PHP executes `file_get_contents()`.
5. The server reads the lab's secret file.
6. PHP returns the contents through the HTTP response.

**Evidence of successful exploitation:**

The response contains the secret rather than the PHP source code.

### Step 10: Complete the Lab

1. Copy the secret from the Repeater response.
2. Return to the PortSwigger lab.
3. Select Submit solution if prompted.
4. Paste the secret.
5. Submit the solution.
6. Verify that PortSwigger marks the lab as solved.

---

## 6. HTTP Request Analysis

### File Upload Request

A typical multipart request looks like:

```http
POST /my-account/avatar HTTP/1.1
Host: YOUR-LAB-HOST
Cookie: session=YOUR-SESSION
Content-Type: multipart/form-data; boundary=----BOUNDARY

------BOUNDARY
Content-Disposition: form-data; name="avatar"; filename="exploit.php"
Content-Type: application/octet-stream

[PHP file contents]
------BOUNDARY--
```

### Important Request Fields

| Field | Explanation |
|---|---|
| POST | Sends the uploaded file to the application |
| filename | Client-provided filename |
| Content-Type | MIME type supplied by the client |
| multipart/form-data | HTTP format used for file uploads |
| Cookie | Maintains the authenticated session |

### File Retrieval Request

```http
GET /files/avatars/exploit.php HTTP/1.1
Host: YOUR-LAB-HOST
Cookie: session=YOUR-SESSION
```

The GET request accesses the uploaded file.

The server-side PHP interpreter processes the file and returns its output.

---

## 7. Root Cause Analysis

The main security failures are:

1. The application does not adequately validate uploaded files.
2. The backend trusts untrusted user-supplied file content.
3. Executable files are stored in a web-accessible directory.
4. The web server allows PHP execution inside the upload directory.
5. Uploaded content is not isolated from application code.

### Key Technical Understanding

File validation and execution prevention are two different security controls.

Even if an application accidentally accepts a PHP file, storing it outside the web root and disabling script execution in upload storage can prevent this particular RCE attack.

---

## 8. Security Impact

Successful exploitation can lead to:

- Sensitive file disclosure.
- Exposure of application configuration.
- Disclosure of credentials and secrets.
- Unauthorized server-side operations.
- Potential compromise of connected services.
- Further server compromise depending on process permissions and server configuration.

### Lab-Specific Impact

The uploaded PHP file reads the lab-specific secret file and exposes its contents through the HTTP response.

---

## 9. Secure Remediation

### Recommended Security Controls

1. Implement an allowlist of permitted file types.
2. Validate file content using file signatures and trusted parsers.
3. Never trust the client-provided MIME type.
4. Generate random filenames on the server.
5. Store uploaded files outside the web root.
6. Disable server-side script execution in upload directories.
7. Implement file-size restrictions.
8. Apply least-privilege filesystem permissions.
9. Decode and re-encode uploaded images.
10. Implement proper authentication and authorization for upload and download operations.

### 9.1 Java — Spring Boot Secure Implementation

Use Apache Tika for file-content detection.

Maven dependency:

```xml
<dependency>
    <groupId>org.apache.tika</groupId>
    <artifactId>tika-core</artifactId>
    <version>${tika.version}</version>
</dependency>
```

Example service:

```java
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.UUID;

import org.apache.tika.Tika;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

@Service
public class AvatarStorageService {

    private static final long MAX_SIZE = 5 * 1024 * 1024;

    private static final Set<String> ALLOWED_TYPES =
            Set.of("image/jpeg", "image/png");

    private final Path uploadDirectory =
            Path.of("/var/app-private/avatars");

    private final Tika tika = new Tika();

    public String upload(MultipartFile file) throws Exception {

        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("Empty file");
        }

        if (file.getSize() > MAX_SIZE) {
            throw new IllegalArgumentException("File too large");
        }

        String detectedType;

        try (InputStream input = file.getInputStream()) {
            detectedType = tika.detect(input);
        }

        if (!ALLOWED_TYPES.contains(detectedType)) {
            throw new IllegalArgumentException(
                    "Unsupported file type");
        }

        String extension = detectedType.equals("image/jpeg")
                ? ".jpg" : ".png";

        Files.createDirectories(uploadDirectory);

        String filename = UUID.randomUUID() + extension;

        Path destination =
                uploadDirectory.resolve(filename).normalize();

        if (!destination.getParent()
                .equals(uploadDirectory.normalize())) {
            throw new IllegalArgumentException("Invalid path");
        }

        file.transferTo(destination);

        return filename;
    }
}
```

**Security improvements:**

- MIME detection based on file content.
- Extension allowlisting.
- Random server-generated filenames.
- File-size restriction.
- Storage outside the public web directory.

Production applications should additionally decode and re-encode images, enforce image dimensions, use patched dependencies, and implement controlled file serving.

### 9.2 Python — FastAPI Secure Implementation

Install dependencies:

```bash
pip install fastapi python-multipart python-magic
```

Example implementation:

```python
from pathlib import Path
from uuid import uuid4

import magic

from fastapi import FastAPI, UploadFile, File, HTTPException

app = FastAPI()

UPLOAD_DIR = Path("/var/app-private/avatars")

MAX_SIZE = 5 * 1024 * 1024

ALLOWED_TYPES = {
    "image/jpeg": ".jpg",
    "image/png": ".png"
}


@app.post("/avatar")
async def upload_avatar(file: UploadFile = File(...)):

    content = await file.read(MAX_SIZE + 1)

    if not content:
        raise HTTPException(400, "Empty file")

    if len(content) > MAX_SIZE:
        raise HTTPException(413, "File too large")

    detected_type = magic.from_buffer(
        content,
        mime=True
    )

    if detected_type not in ALLOWED_TYPES:
        raise HTTPException(415, "Unsupported file type")

    extension = ALLOWED_TYPES[detected_type]

    filename = f"{uuid4().hex}{extension}"

    UPLOAD_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    destination = (UPLOAD_DIR / filename).resolve()

    if destination.parent != UPLOAD_DIR.resolve():
        raise HTTPException(400, "Invalid path")

    destination.write_bytes(content)

    return {
        "message": "Upload successful",
        "file_id": filename
    }
```

**Security improvements:**

- File-content validation.
- Allowlisted MIME types.
- Random filenames.
- File-size restriction.
- Private upload storage.

Production applications should also implement image decoding/re-encoding, controlled file retrieval, authorization, quotas, and bounded streaming.

---

## 10. Optional Automation Script

The actual exploitation is performed manually using Burp Suite to understand the HTTP request and server response.

This Python script only generates the lab-specific PHP proof-of-concept file.

Create:

`create_lab_poc.py`

```python
from pathlib import Path

payload = """<?php
echo file_get_contents('/home/carlos/secret');
?>
"""

output = Path("exploit.php")

output.write_text(payload, encoding="utf-8")

print(f"Created: {output.resolve()}")
print("Use only in your authorized PortSwigger lab.")
```

Run:

```bash
python create_lab_poc.py
```

Expected output:

```text
Created: .../exploit.php
Use only in your authorized PortSwigger lab.
```

The script does not automatically upload files or send requests. Burp Proxy and Repeater are used for the actual lab exercise.

---

