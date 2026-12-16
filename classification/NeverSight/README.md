# NeverSight skills by CWE

[Source snapshot](https://github.com/NeverSight/learn-skills.dev/tree/bd7506dac48949824663615b7619d5ea78c59654) · [Classification index](index.json) · [MITRE CWE](https://cwe.mitre.org/)

All 16,709 classified source paths appear in this index. They cover 190 distinct CWE IDs. Of those, 144 are primary classifications and 46 appear only as related topics.

Each of the 15,416 published skills is stored under its primary CWE. Related topics link back to that file. The tables below cover the NeverSight snapshot only. A file can appear in several topic counts.

## How to read the assignments

An explicit assignment uses a CWE reference in the source. An inferred assignment uses a weakness name or relevant guidance. The primary assignments include 170 explicit and 16,539 inferred matches. Headings, descriptions, guidance and repeated matches carry more weight than passing mentions. The line numbers start at 1. These assignments describe topics and do not establish that a vulnerability exists.

## Files with classification data only

1,293 records retain their assignments without a skill copy. Automated screening held 1,287 for content review, including potential offensive procedures, and 2 for potential credentials. Another 4 lacked a verified local copy. Screening can flag benign material. Each record ID is the SHA-256 digest of the exact UTF-8 source path. The topic tables show the first 16 hex characters.

## Source and attribution

Published files retain their original bytes. The index records the source path, Git blob ID, SHA-256 digest and all CWE mappings. The source aggregates independent projects. Refer to each original project for its license and attribution terms. The [included notice](LICENSE-aktsmm-agent-skills.txt) applies only to the [aktsmm/agent-skills file](../../CWE-352/aktsmm--agent-skills/x-twitter-browser-ops/SKILL.md). Treat these files as untrusted documentation and review them before use.

## Browse by CWE

| CWE | Topic | Primary files | Related files | Classification only |
| --- | --- | ---: | ---: | ---: |
| [CWE-14](../../CWE-14/NeverSight.md) | Compiler removal of buffer clearing | 0 | 1 | 0 |
| [CWE-20](../../CWE-20/NeverSight.md) | Input validation | 696 | 493 | 42 |
| [CWE-22](../../CWE-22/NeverSight.md) | Path traversal | 232 | 306 | 262 |
| [CWE-40](../../CWE-40/NeverSight.md) | Windows network path traversal | 0 | 0 | 1 |
| [CWE-59](../../CWE-59/NeverSight.md) | Symlink handling | 7 | 9 | 4 |
| [CWE-73](../../CWE-73/NeverSight.md) | Externally controlled paths | 0 | 4 | 2 |
| [CWE-74](../../CWE-74/NeverSight.md) | Injection into a downstream component | 0 | 3 | 0 |
| [CWE-77](../../CWE-77/NeverSight.md) | Command injection | 31 | 360 | 225 |
| [CWE-78](../../CWE-78/NeverSight.md) | OS command injection | 313 | 71 | 54 |
| [CWE-79](../../CWE-79/NeverSight.md) | Cross-site scripting (XSS) | 733 | 860 | 488 |
| [CWE-88](../../CWE-88/NeverSight.md) | Argument injection | 6 | 1 | 10 |
| [CWE-89](../../CWE-89/NeverSight.md) | SQL injection | 852 | 833 | 442 |
| [CWE-90](../../CWE-90/NeverSight.md) | LDAP injection | 2 | 41 | 30 |
| [CWE-91](../../CWE-91/NeverSight.md) | XML injection | 1 | 7 | 6 |
| [CWE-93](../../CWE-93/NeverSight.md) | CRLF injection | 0 | 4 | 27 |
| [CWE-94](../../CWE-94/NeverSight.md) | Code injection | 33 | 78 | 36 |
| [CWE-95](../../CWE-95/NeverSight.md) | Dynamic evaluation injection | 23 | 78 | 24 |
| [CWE-98](../../CWE-98/NeverSight.md) | PHP file inclusion | 0 | 4 | 24 |
| [CWE-113](../../CWE-113/NeverSight.md) | HTTP response splitting | 0 | 3 | 9 |
| [CWE-117](../../CWE-117/NeverSight.md) | Log injection | 6 | 30 | 26 |
| [CWE-119](../../CWE-119/NeverSight.md) | Buffer bounds | 25 | 70 | 60 |
| [CWE-121](../../CWE-121/NeverSight.md) | Stack buffer overflow | 0 | 1 | 16 |
| [CWE-122](../../CWE-122/NeverSight.md) | Heap buffer overflow | 0 | 9 | 6 |
| [CWE-123](../../CWE-123/NeverSight.md) | Uncontrolled write destination and value | 1 | 0 | 0 |
| [CWE-125](../../CWE-125/NeverSight.md) | Out-of-bounds read | 2 | 3 | 17 |
| [CWE-126](../../CWE-126/NeverSight.md) | Buffer over-read | 1 | 1 | 2 |
| [CWE-129](../../CWE-129/NeverSight.md) | Array index validation | 0 | 1 | 1 |
| [CWE-134](../../CWE-134/NeverSight.md) | Format string control | 2 | 4 | 14 |
| [CWE-190](../../CWE-190/NeverSight.md) | Integer overflow | 58 | 45 | 59 |
| [CWE-191](../../CWE-191/NeverSight.md) | Integer underflow | 1 | 1 | 1 |
| [CWE-193](../../CWE-193/NeverSight.md) | Off-by-one errors | 139 | 121 | 8 |
| [CWE-200](../../CWE-200/NeverSight.md) | Sensitive information exposure | 115 | 243 | 78 |
| [CWE-201](../../CWE-201/NeverSight.md) | Sensitive data in sent messages | 116 | 37 | 2 |
| [CWE-208](../../CWE-208/NeverSight.md) | Timing side channels | 74 | 97 | 62 |
| [CWE-209](../../CWE-209/NeverSight.md) | Sensitive error responses | 64 | 147 | 17 |
| [CWE-212](../../CWE-212/NeverSight.md) | Sensitive data removal | 6 | 2 | 1 |
| [CWE-214](../../CWE-214/NeverSight.md) | Command-line secret exposure | 16 | 2 | 1 |
| [CWE-215](../../CWE-215/NeverSight.md) | Debug code disclosing sensitive values | 1 | 1 | 0 |
| [CWE-226](../../CWE-226/NeverSight.md) | Residual data before reuse | 0 | 1 | 0 |
| [CWE-234](../../CWE-234/NeverSight.md) | Missing parameter handling | 0 | 1 | 0 |
| [CWE-235](../../CWE-235/NeverSight.md) | Extra parameter handling | 0 | 1 | 0 |
| [CWE-244](../../CWE-244/NeverSight.md) | Incomplete clearing of heap memory | 0 | 1 | 0 |
| [CWE-248](../../CWE-248/NeverSight.md) | Uncaught exceptions | 150 | 93 | 10 |
| [CWE-250](../../CWE-250/NeverSight.md) | Unnecessary elevated privileges | 118 | 42 | 2 |
| [CWE-252](../../CWE-252/NeverSight.md) | Unchecked return values | 13 | 11 | 3 |
| [CWE-256](../../CWE-256/NeverSight.md) | Plaintext passwords | 15 | 52 | 1 |
| [CWE-259](../../CWE-259/NeverSight.md) | Hard-coded passwords | 43 | 49 | 10 |
| [CWE-269](../../CWE-269/NeverSight.md) | Privilege management | 11 | 10 | 5 |
| [CWE-274](../../CWE-274/NeverSight.md) | Insufficient privilege handling | 0 | 1 | 0 |
| [CWE-276](../../CWE-276/NeverSight.md) | Unsafe default permissions | 0 | 1 | 0 |
| [CWE-280](../../CWE-280/NeverSight.md) | Insufficient permission handling | 0 | 1 | 0 |
| [CWE-284](../../CWE-284/NeverSight.md) | Access control | 14 | 176 | 114 |
| [CWE-285](../../CWE-285/NeverSight.md) | Authorization flaws | 0 | 1 | 0 |
| [CWE-287](../../CWE-287/NeverSight.md) | Authentication | 74 | 299 | 383 |
| [CWE-290](../../CWE-290/NeverSight.md) | Authentication spoofing | 3 | 0 | 0 |
| [CWE-295](../../CWE-295/NeverSight.md) | TLS certificate validation | 59 | 37 | 21 |
| [CWE-297](../../CWE-297/NeverSight.md) | TLS hostname verification | 2 | 0 | 1 |
| [CWE-306](../../CWE-306/NeverSight.md) | Missing authentication | 165 | 119 | 41 |
| [CWE-307](../../CWE-307/NeverSight.md) | Authentication attempt limits | 23 | 124 | 16 |
| [CWE-311](../../CWE-311/NeverSight.md) | Missing encryption | 6 | 14 | 2 |
| [CWE-312](../../CWE-312/NeverSight.md) | Unencrypted sensitive storage | 18 | 32 | 6 |
| [CWE-319](../../CWE-319/NeverSight.md) | Unencrypted sensitive traffic | 4 | 7 | 5 |
| [CWE-321](../../CWE-321/NeverSight.md) | Hard-coded cryptographic keys | 18 | 21 | 3 |
| [CWE-326](../../CWE-326/NeverSight.md) | Encryption strength | 1 | 0 | 0 |
| [CWE-327](../../CWE-327/NeverSight.md) | Unsafe cryptographic algorithms | 2 | 40 | 20 |
| [CWE-328](../../CWE-328/NeverSight.md) | Weak hashes | 5 | 17 | 9 |
| [CWE-330](../../CWE-330/NeverSight.md) | Insufficient randomness | 2 | 11 | 11 |
| [CWE-338](../../CWE-338/NeverSight.md) | Cryptographically unsafe PRNG | 0 | 4 | 4 |
| [CWE-345](../../CWE-345/NeverSight.md) | Data authenticity | 0 | 2 | 0 |
| [CWE-346](../../CWE-346/NeverSight.md) | Origin verification | 3 | 7 | 12 |
| [CWE-347](../../CWE-347/NeverSight.md) | Signature verification | 254 | 134 | 26 |
| [CWE-352](../../CWE-352/NeverSight.md) | Cross-site request forgery (CSRF) | 510 | 548 | 247 |
| [CWE-356](../../CWE-356/NeverSight.md) | Missing user confirmation | 185 | 19 | 3 |
| [CWE-359](../../CWE-359/NeverSight.md) | Personal information disclosure | 41 | 62 | 38 |
| [CWE-362](../../CWE-362/NeverSight.md) | Race conditions | 1,239 | 671 | 209 |
| [CWE-367](../../CWE-367/NeverSight.md) | Time-of-check and time-of-use races | 29 | 95 | 76 |
| [CWE-369](../../CWE-369/NeverSight.md) | Division by zero | 27 | 3 | 11 |
| [CWE-378](../../CWE-378/NeverSight.md) | Temporary file permissions | 1 | 0 | 0 |
| [CWE-384](../../CWE-384/NeverSight.md) | Session fixation | 5 | 73 | 77 |
| [CWE-390](../../CWE-390/NeverSight.md) | Ignored errors | 58 | 26 | 0 |
| [CWE-394](../../CWE-394/NeverSight.md) | Unexpected return codes | 0 | 1 | 0 |
| [CWE-396](../../CWE-396/NeverSight.md) | Generic exception catches | 0 | 1 | 0 |
| [CWE-397](../../CWE-397/NeverSight.md) | Generic exception declarations | 0 | 1 | 0 |
| [CWE-400](../../CWE-400/NeverSight.md) | Resource exhaustion | 203 | 237 | 83 |
| [CWE-401](../../CWE-401/NeverSight.md) | Memory leaks | 994 | 551 | 17 |
| [CWE-404](../../CWE-404/NeverSight.md) | Resource shutdown | 1 | 1 | 0 |
| [CWE-415](../../CWE-415/NeverSight.md) | Double free | 4 | 20 | 22 |
| [CWE-416](../../CWE-416/NeverSight.md) | Use after free | 32 | 31 | 33 |
| [CWE-426](../../CWE-426/NeverSight.md) | Untrusted search paths | 4 | 2 | 19 |
| [CWE-427](../../CWE-427/NeverSight.md) | Uncontrolled search path entries | 0 | 1 | 0 |
| [CWE-434](../../CWE-434/NeverSight.md) | Unrestricted file upload | 3 | 31 | 12 |
| [CWE-436](../../CWE-436/NeverSight.md) | Conflicting interpretations | 0 | 0 | 1 |
| [CWE-444](../../CWE-444/NeverSight.md) | HTTP request smuggling | 0 | 2 | 61 |
| [CWE-456](../../CWE-456/NeverSight.md) | Uninitialized variables | 1 | 0 | 0 |
| [CWE-457](../../CWE-457/NeverSight.md) | Uninitialized variables | 0 | 1 | 0 |
| [CWE-460](../../CWE-460/NeverSight.md) | Exception cleanup | 0 | 1 | 0 |
| [CWE-470](../../CWE-470/NeverSight.md) | Unsafe reflection | 1 | 2 | 2 |
| [CWE-473](../../CWE-473/NeverSight.md) | Externally changed PHP variables | 0 | 0 | 1 |
| [CWE-476](../../CWE-476/NeverSight.md) | Null pointer dereference | 25 | 27 | 4 |
| [CWE-477](../../CWE-477/NeverSight.md) | Obsolete functions | 11 | 5 | 0 |
| [CWE-478](../../CWE-478/NeverSight.md) | Missing default branch | 0 | 1 | 0 |
| [CWE-484](../../CWE-484/NeverSight.md) | Unintended switch fallthrough | 0 | 1 | 0 |
| [CWE-488](../../CWE-488/NeverSight.md) | Cross-session data exposure | 6 | 6 | 1 |
| [CWE-489](../../CWE-489/NeverSight.md) | Debug functionality in production | 6 | 41 | 8 |
| [CWE-494](../../CWE-494/NeverSight.md) | Integrity of downloaded code | 4 | 2 | 0 |
| [CWE-502](../../CWE-502/NeverSight.md) | Unsafe deserialization | 43 | 145 | 101 |
| [CWE-521](../../CWE-521/NeverSight.md) | Weak password requirements | 2 | 47 | 20 |
| [CWE-522](../../CWE-522/NeverSight.md) | Credential protection | 8 | 1 | 2 |
| [CWE-526](../../CWE-526/NeverSight.md) | Unencrypted secrets in environment variables | 0 | 1 | 0 |
| [CWE-532](../../CWE-532/NeverSight.md) | Sensitive data in logs | 318 | 346 | 40 |
| [CWE-540](../../CWE-540/NeverSight.md) | Secrets in source code | 414 | 117 | 6 |
| [CWE-548](../../CWE-548/NeverSight.md) | Directory listing exposure | 1 | 7 | 5 |
| [CWE-550](../../CWE-550/NeverSight.md) | Sensitive server errors | 0 | 1 | 0 |
| [CWE-561](../../CWE-561/NeverSight.md) | Dead code | 1,112 | 281 | 44 |
| [CWE-598](../../CWE-598/NeverSight.md) | Secrets in URLs | 4 | 8 | 0 |
| [CWE-601](../../CWE-601/NeverSight.md) | Open redirects | 16 | 83 | 113 |
| [CWE-602](../../CWE-602/NeverSight.md) | Client-only security checks | 21 | 33 | 0 |
| [CWE-611](../../CWE-611/NeverSight.md) | XML external entities (XXE) | 9 | 64 | 149 |
| [CWE-614](../../CWE-614/NeverSight.md) | Secure cookie flag | 0 | 7 | 1 |
| [CWE-617](../../CWE-617/NeverSight.md) | Reachable assertions | 0 | 1 | 0 |
| [CWE-621](../../CWE-621/NeverSight.md) | Variable extraction mistakes | 0 | 0 | 1 |
| [CWE-636](../../CWE-636/NeverSight.md) | Insecure failure behavior | 0 | 2 | 0 |
| [CWE-639](../../CWE-639/NeverSight.md) | Object access by user-controlled ID | 62 | 187 | 312 |
| [CWE-640](../../CWE-640/NeverSight.md) | Unsafe password recovery | 0 | 9 | 28 |
| [CWE-643](../../CWE-643/NeverSight.md) | XPath injection | 1 | 1 | 0 |
| [CWE-674](../../CWE-674/NeverSight.md) | Uncontrolled recursion | 56 | 19 | 8 |
| [CWE-675](../../CWE-675/NeverSight.md) | Accidental repeated operations | 1 | 1 | 0 |
| [CWE-703](../../CWE-703/NeverSight.md) | Exceptional conditions | 0 | 1 | 0 |
| [CWE-732](../../CWE-732/NeverSight.md) | Incorrect resource permissions | 3 | 8 | 6 |
| [CWE-754](../../CWE-754/NeverSight.md) | Unchecked exceptional conditions | 0 | 1 | 0 |
| [CWE-755](../../CWE-755/NeverSight.md) | Exception handling gaps | 0 | 1 | 0 |
| [CWE-756](../../CWE-756/NeverSight.md) | Missing custom error pages | 0 | 1 | 0 |
| [CWE-757](../../CWE-757/NeverSight.md) | Downgrade during algorithm negotiation | 0 | 0 | 1 |
| [CWE-759](../../CWE-759/NeverSight.md) | Unsalted hashes | 0 | 1 | 0 |
| [CWE-770](../../CWE-770/NeverSight.md) | Unbounded resource allocation | 97 | 82 | 5 |
| [CWE-772](../../CWE-772/NeverSight.md) | Unreleased resources | 114 | 110 | 11 |
| [CWE-775](../../CWE-775/NeverSight.md) | File handle leaks | 1 | 5 | 2 |
| [CWE-776](../../CWE-776/NeverSight.md) | Recursive XML entity expansion | 0 | 0 | 1 |
| [CWE-787](../../CWE-787/NeverSight.md) | Out-of-bounds write | 7 | 1 | 17 |
| [CWE-798](../../CWE-798/NeverSight.md) | Hard-coded credentials | 1,226 | 844 | 179 |
| [CWE-799](../../CWE-799/NeverSight.md) | Request frequency limits | 539 | 387 | 90 |
| [CWE-807](../../CWE-807/NeverSight.md) | Security decisions using untrusted input | 0 | 2 | 0 |
| [CWE-829](../../CWE-829/NeverSight.md) | Untrusted dependencies | 39 | 39 | 51 |
| [CWE-833](../../CWE-833/NeverSight.md) | Deadlocks | 92 | 66 | 1 |
| [CWE-834](../../CWE-834/NeverSight.md) | Excessive iterations | 63 | 10 | 2 |
| [CWE-835](../../CWE-835/NeverSight.md) | Infinite loops | 530 | 164 | 23 |
| [CWE-837](../../CWE-837/NeverSight.md) | Duplicate one-time actions | 100 | 32 | 2 |
| [CWE-841](../../CWE-841/NeverSight.md) | Workflow bypass | 1 | 5 | 33 |
| [CWE-862](../../CWE-862/NeverSight.md) | Missing authorization | 57 | 111 | 29 |
| [CWE-863](../../CWE-863/NeverSight.md) | Incorrect authorization | 4 | 37 | 43 |
| [CWE-908](../../CWE-908/NeverSight.md) | Use before initialization | 0 | 1 | 0 |
| [CWE-915](../../CWE-915/NeverSight.md) | Mass assignment | 12 | 41 | 7 |
| [CWE-916](../../CWE-916/NeverSight.md) | Weak password hashing | 30 | 127 | 12 |
| [CWE-917](../../CWE-917/NeverSight.md) | Expression language injection | 0 | 1 | 1 |
| [CWE-918](../../CWE-918/NeverSight.md) | Server-side request forgery (SSRF) | 119 | 288 | 415 |
| [CWE-922](../../CWE-922/NeverSight.md) | Insecure storage of secrets | 6 | 16 | 1 |
| [CWE-942](../../CWE-942/NeverSight.md) | Permissive cross-origin policies | 21 | 80 | 65 |
| [CWE-943](../../CWE-943/NeverSight.md) | Data query injection | 19 | 68 | 59 |
| [CWE-1004](../../CWE-1004/NeverSight.md) | HttpOnly cookie flag | 89 | 221 | 21 |
| [CWE-1021](../../CWE-1021/NeverSight.md) | Clickjacking | 53 | 165 | 75 |
| [CWE-1022](../../CWE-1022/NeverSight.md) | Unsafe opener access | 0 | 3 | 16 |
| [CWE-1047](../../CWE-1047/NeverSight.md) | Circular module dependencies | 98 | 70 | 0 |
| [CWE-1060](../../CWE-1060/NeverSight.md) | Excessive database queries | 834 | 568 | 11 |
| [CWE-1069](../../CWE-1069/NeverSight.md) | Empty exception handlers | 65 | 67 | 3 |
| [CWE-1099](../../CWE-1099/NeverSight.md) | Inconsistent identifiers | 12 | 9 | 1 |
| [CWE-1104](../../CWE-1104/NeverSight.md) | Unmaintained dependencies | 29 | 31 | 7 |
| [CWE-1110](../../CWE-1110/NeverSight.md) | Design documentation gaps | 6 | 0 | 0 |
| [CWE-1111](../../CWE-1111/NeverSight.md) | Undocumented interfaces | 20 | 14 | 15 |
| [CWE-1188](../../CWE-1188/NeverSight.md) | Unsafe initialization defaults | 0 | 1 | 0 |
| [CWE-1275](../../CWE-1275/NeverSight.md) | SameSite cookies | 36 | 225 | 48 |
| [CWE-1284](../../CWE-1284/NeverSight.md) | Input quantities | 7 | 3 | 0 |
| [CWE-1286](../../CWE-1286/NeverSight.md) | Input syntax | 61 | 25 | 3 |
| [CWE-1287](../../CWE-1287/NeverSight.md) | Input types | 0 | 1 | 1 |
| [CWE-1321](../../CWE-1321/NeverSight.md) | Prototype pollution | 20 | 63 | 66 |
| [CWE-1329](../../CWE-1329/NeverSight.md) | Non-updatable components | 0 | 1 | 0 |
| [CWE-1333](../../CWE-1333/NeverSight.md) | Regular expression denial of service | 13 | 48 | 29 |
| [CWE-1336](../../CWE-1336/NeverSight.md) | Template injection | 14 | 76 | 141 |
| [CWE-1357](../../CWE-1357/NeverSight.md) | Components with uncertain trust | 0 | 1 | 0 |
| [CWE-1392](../../CWE-1392/NeverSight.md) | Default credentials | 19 | 39 | 45 |
| [CWE-1393](../../CWE-1393/NeverSight.md) | Default passwords | 7 | 14 | 6 |
| [CWE-1395](../../CWE-1395/NeverSight.md) | Vulnerable dependencies | 201 | 290 | 71 |
| [CWE-1426](../../CWE-1426/NeverSight.md) | Validation of AI output | 0 | 9 | 1 |
| [CWE-1427](../../CWE-1427/NeverSight.md) | Prompt injection | 707 | 338 | 118 |
| [CWE-1462](../../CWE-1462/NeverSight.md) | Session management | 0 | 10 | 2 |
| [CWE-1463](../../CWE-1463/NeverSight.md) | Session time limits | 2 | 6 | 1 |
| [CWE-1464](../../CWE-1464/NeverSight.md) | Session invalidation | 1 | 1 | 2 |
| [CWE-1465](../../CWE-1465/NeverSight.md) | Invalidation on logout | 0 | 2 | 1 |
| [CWE-1466](../../CWE-1466/NeverSight.md) | Invalidation after credential changes | 0 | 2 | 0 |
| [CWE-1469](../../CWE-1469/NeverSight.md) | Credential expiration | 25 | 28 | 4 |
| [CWE-1471](../../CWE-1471/NeverSight.md) | Parser differentials | 0 | 1 | 20 |
