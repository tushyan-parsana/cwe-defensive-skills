# NeverSight skills by CWE

[Source snapshot](https://github.com/NeverSight/learn-skills.dev/tree/bd7506dac48949824663615b7619d5ea78c59654) · [Classification index](index.json) · [MITRE CWE](https://cwe.mitre.org/)

All 16,709 classified source paths appear in this index. They cover 190 distinct CWE IDs. Of those, 144 are primary classifications and 46 appear only as related topics.

Each of the 15,416 published skills is stored under its primary CWE. Related topics link back to that file. The tables below cover the NeverSight snapshot only. A file can appear in several topic counts.

## How to read the assignments

An explicit assignment uses a CWE reference in the source. An inferred assignment uses a weakness name or relevant guidance. The primary assignments include 170 explicit and 16,539 inferred matches. Headings, descriptions, guidance and repeated matches carry more weight than passing mentions. The line numbers start at 1. These assignments describe topics and do not establish that a vulnerability exists.

## Files with classification data only

1,293 records retain their assignments without a skill copy. Automated screening held 1,287 for content review, including potential offensive procedures, and 2 for potential credentials. Another 4 lacked a verified local copy. Screening can flag benign material. Each record ID is the SHA-256 digest of the exact UTF-8 source path. The topic tables show the first 16 hex characters.

## Source and attribution

Published files retain their original bytes. The index records the source path, Git blob ID, SHA-256 digest and all CWE mappings. The source aggregates independent projects. Refer to each original project for its license and attribution terms. The [included notice](LICENSE-aktsmm-agent-skills.txt) applies only to the [aktsmm/agent-skills file](../../CWE-352%20CSRF/aktsmm--agent-skills/x-twitter-browser-ops/SKILL.md). Treat these files as untrusted documentation and review them before use.

## Browse by CWE

| CWE | Topic | Primary files | Related files | Classification only |
| --- | --- | ---: | ---: | ---: |
| [CWE-14](../../CWE-14%20Compiler%20Removal%20of%20Buffer%20Clearing/NeverSight.md) | Compiler removal of buffer clearing | 0 | 1 | 0 |
| [CWE-20](../../CWE-20%20Improper%20Input%20Validation/NeverSight.md) | Input validation | 696 | 493 | 42 |
| [CWE-22](../../CWE-22%20Path%20Traversal/NeverSight.md) | Path traversal | 232 | 306 | 262 |
| [CWE-40](../../CWE-40%20Windows%20UNC%20Path%20Traversal/NeverSight.md) | Windows network path traversal | 0 | 0 | 1 |
| [CWE-59](../../CWE-59%20Link%20Following/NeverSight.md) | Symlink handling | 7 | 9 | 4 |
| [CWE-73](../../CWE-73%20External%20Control%20of%20File%20Paths/NeverSight.md) | Externally controlled paths | 0 | 4 | 2 |
| [CWE-74](../../CWE-74%20Injection/NeverSight.md) | Injection into a downstream component | 0 | 3 | 0 |
| [CWE-77](../../CWE-77%20Command%20Injection/NeverSight.md) | Command injection | 31 | 360 | 225 |
| [CWE-78](../../CWE-78%20OS%20Command%20Injection/NeverSight.md) | OS command injection | 313 | 71 | 54 |
| [CWE-79](../../CWE-79%20XSS/NeverSight.md) | Cross-site scripting (XSS) | 733 | 860 | 488 |
| [CWE-88](../../CWE-88%20Argument%20Injection/NeverSight.md) | Argument injection | 6 | 1 | 10 |
| [CWE-89](../../CWE-89%20SQL%20Injection/NeverSight.md) | SQL injection | 852 | 833 | 442 |
| [CWE-90](../../CWE-90%20LDAP%20Injection/NeverSight.md) | LDAP injection | 2 | 41 | 30 |
| [CWE-91](../../CWE-91%20XML%20Injection/NeverSight.md) | XML injection | 1 | 7 | 6 |
| [CWE-93](../../CWE-93%20CRLF%20Injection/NeverSight.md) | CRLF injection | 0 | 4 | 27 |
| [CWE-94](../../CWE-94%20Code%20Injection/NeverSight.md) | Code injection | 33 | 78 | 36 |
| [CWE-95](../../CWE-95%20Eval%20Injection/NeverSight.md) | Dynamic evaluation injection | 23 | 78 | 24 |
| [CWE-98](../../CWE-98%20PHP%20File%20Inclusion/NeverSight.md) | PHP file inclusion | 0 | 4 | 24 |
| [CWE-113](../../CWE-113%20HTTP%20Header%20CRLF%20Injection/NeverSight.md) | HTTP response splitting | 0 | 3 | 9 |
| [CWE-117](../../CWE-117%20Log%20Injection/NeverSight.md) | Log injection | 6 | 30 | 26 |
| [CWE-119](../../CWE-119%20Buffer%20Bounds%20Errors/NeverSight.md) | Buffer bounds | 25 | 70 | 60 |
| [CWE-121](../../CWE-121%20Stack%20Buffer%20Overflow/NeverSight.md) | Stack buffer overflow | 0 | 1 | 16 |
| [CWE-122](../../CWE-122%20Heap%20Buffer%20Overflow/NeverSight.md) | Heap buffer overflow | 0 | 9 | 6 |
| [CWE-123](../../CWE-123%20Write-What-Where/NeverSight.md) | Uncontrolled write destination and value | 1 | 0 | 0 |
| [CWE-125](../../CWE-125%20Out-of-Bounds%20Read/NeverSight.md) | Out-of-bounds read | 2 | 3 | 17 |
| [CWE-126](../../CWE-126%20Buffer%20Over-Read/NeverSight.md) | Buffer over-read | 1 | 1 | 2 |
| [CWE-129](../../CWE-129%20Improper%20Array%20Index%20Validation/NeverSight.md) | Array index validation | 0 | 1 | 1 |
| [CWE-134](../../CWE-134%20Uncontrolled%20Format%20String/NeverSight.md) | Format string control | 2 | 4 | 14 |
| [CWE-190](../../CWE-190%20Integer%20Overflow/NeverSight.md) | Integer overflow | 58 | 45 | 59 |
| [CWE-191](../../CWE-191%20Integer%20Underflow/NeverSight.md) | Integer underflow | 1 | 1 | 1 |
| [CWE-193](../../CWE-193%20Off-by-One%20Error/NeverSight.md) | Off-by-one errors | 139 | 121 | 8 |
| [CWE-200](../../CWE-200%20Sensitive%20Information%20Exposure/NeverSight.md) | Sensitive information exposure | 115 | 243 | 78 |
| [CWE-201](../../CWE-201%20Sensitive%20Data%20in%20Sent%20Messages/NeverSight.md) | Sensitive data in sent messages | 116 | 37 | 2 |
| [CWE-208](../../CWE-208%20Timing%20Side%20Channel/NeverSight.md) | Timing side channels | 74 | 97 | 62 |
| [CWE-209](../../CWE-209%20Sensitive%20Data%20in%20Error%20Messages/NeverSight.md) | Sensitive error responses | 64 | 147 | 17 |
| [CWE-212](../../CWE-212%20Incomplete%20Sensitive%20Data%20Removal/NeverSight.md) | Sensitive data removal | 6 | 2 | 1 |
| [CWE-214](../../CWE-214%20Visible%20Sensitive%20Process%20Arguments/NeverSight.md) | Command-line secret exposure | 16 | 2 | 1 |
| [CWE-215](../../CWE-215%20Sensitive%20Data%20in%20Debug%20Code/NeverSight.md) | Debug code disclosing sensitive values | 1 | 1 | 0 |
| [CWE-226](../../CWE-226%20Data%20Exposure%20on%20Resource%20Reuse/NeverSight.md) | Residual data before reuse | 0 | 1 | 0 |
| [CWE-234](../../CWE-234%20Missing%20Parameter%20Handling/NeverSight.md) | Missing parameter handling | 0 | 1 | 0 |
| [CWE-235](../../CWE-235%20Extra%20Parameter%20Handling/NeverSight.md) | Extra parameter handling | 0 | 1 | 0 |
| [CWE-244](../../CWE-244%20Incomplete%20Heap%20Clearing/NeverSight.md) | Incomplete clearing of heap memory | 0 | 1 | 0 |
| [CWE-248](../../CWE-248%20Uncaught%20Exception/NeverSight.md) | Uncaught exceptions | 150 | 93 | 10 |
| [CWE-250](../../CWE-250%20Unnecessary%20Privileges/NeverSight.md) | Unnecessary elevated privileges | 118 | 42 | 2 |
| [CWE-252](../../CWE-252%20Unchecked%20Return%20Value/NeverSight.md) | Unchecked return values | 13 | 11 | 3 |
| [CWE-256](../../CWE-256%20Plaintext%20Password%20Storage/NeverSight.md) | Plaintext passwords | 15 | 52 | 1 |
| [CWE-259](../../CWE-259%20Hardcoded%20Password/NeverSight.md) | Hard-coded passwords | 43 | 49 | 10 |
| [CWE-269](../../CWE-269%20Improper%20Privilege%20Management/NeverSight.md) | Privilege management | 11 | 10 | 5 |
| [CWE-274](../../CWE-274%20Mishandled%20Insufficient%20Privileges/NeverSight.md) | Insufficient privilege handling | 0 | 1 | 0 |
| [CWE-276](../../CWE-276%20Incorrect%20Default%20Permissions/NeverSight.md) | Unsafe default permissions | 0 | 1 | 0 |
| [CWE-280](../../CWE-280%20Insufficient%20Permissions%20Handling/NeverSight.md) | Insufficient permission handling | 0 | 1 | 0 |
| [CWE-284](../../CWE-284%20Improper%20Access%20Control/NeverSight.md) | Access control | 14 | 176 | 114 |
| [CWE-285](../../CWE-285%20Improper%20Authorization/NeverSight.md) | Authorization flaws | 0 | 1 | 0 |
| [CWE-287](../../CWE-287%20Improper%20Authentication/NeverSight.md) | Authentication | 74 | 299 | 383 |
| [CWE-290](../../CWE-290%20Authentication%20Bypass%20by%20Spoofing/NeverSight.md) | Authentication spoofing | 3 | 0 | 0 |
| [CWE-295](../../CWE-295%20Improper%20Certificate%20Validation/NeverSight.md) | TLS certificate validation | 59 | 37 | 21 |
| [CWE-297](../../CWE-297%20Certificate%20Hostname%20Mismatch/NeverSight.md) | TLS hostname verification | 2 | 0 | 1 |
| [CWE-306](../../CWE-306%20Missing%20Authentication/NeverSight.md) | Missing authentication | 165 | 119 | 41 |
| [CWE-307](../../CWE-307%20Excessive%20Authentication%20Attempts/NeverSight.md) | Authentication attempt limits | 23 | 124 | 16 |
| [CWE-311](../../CWE-311%20Missing%20Encryption/NeverSight.md) | Missing encryption | 6 | 14 | 2 |
| [CWE-312](../../CWE-312%20Cleartext%20Storage/NeverSight.md) | Unencrypted sensitive storage | 18 | 32 | 6 |
| [CWE-319](../../CWE-319%20Cleartext%20Transmission/NeverSight.md) | Unencrypted sensitive traffic | 4 | 7 | 5 |
| [CWE-321](../../CWE-321%20Hardcoded%20Cryptographic%20Key/NeverSight.md) | Hard-coded cryptographic keys | 18 | 21 | 3 |
| [CWE-326](../../CWE-326%20Inadequate%20Encryption%20Strength/NeverSight.md) | Encryption strength | 1 | 0 | 0 |
| [CWE-327](../../CWE-327%20Weak%20Cryptographic%20Algorithm/NeverSight.md) | Unsafe cryptographic algorithms | 2 | 40 | 20 |
| [CWE-328](../../CWE-328%20Weak%20Hash/NeverSight.md) | Weak hashes | 5 | 17 | 9 |
| [CWE-330](../../CWE-330%20Insufficient%20Randomness/NeverSight.md) | Insufficient randomness | 2 | 11 | 11 |
| [CWE-338](../../CWE-338%20Weak%20PRNG/NeverSight.md) | Cryptographically unsafe PRNG | 0 | 4 | 4 |
| [CWE-345](../../CWE-345%20Insufficient%20Data%20Authenticity%20Checks/NeverSight.md) | Data authenticity | 0 | 2 | 0 |
| [CWE-346](../../CWE-346%20Origin%20Validation%20Error/NeverSight.md) | Origin verification | 3 | 7 | 12 |
| [CWE-347](../../CWE-347%20Improper%20Signature%20Verification/NeverSight.md) | Signature verification | 254 | 134 | 26 |
| [CWE-352](../../CWE-352%20CSRF/NeverSight.md) | Cross-site request forgery (CSRF) | 510 | 548 | 247 |
| [CWE-356](../../CWE-356%20Missing%20User%20Interaction/NeverSight.md) | Missing user confirmation | 185 | 19 | 3 |
| [CWE-359](../../CWE-359%20Private%20Information%20Exposure/NeverSight.md) | Personal information disclosure | 41 | 62 | 38 |
| [CWE-362](../../CWE-362%20Race%20Condition/NeverSight.md) | Race conditions | 1,239 | 671 | 209 |
| [CWE-367](../../CWE-367%20TOCTOU%20Race%20Condition/NeverSight.md) | Time-of-check and time-of-use races | 29 | 95 | 76 |
| [CWE-369](../../CWE-369%20Divide%20by%20Zero/NeverSight.md) | Division by zero | 27 | 3 | 11 |
| [CWE-378](../../CWE-378%20Insecure%20Temporary%20File%20Permissions/NeverSight.md) | Temporary file permissions | 1 | 0 | 0 |
| [CWE-384](../../CWE-384%20Session%20Fixation/NeverSight.md) | Session fixation | 5 | 73 | 77 |
| [CWE-390](../../CWE-390%20Ignored%20Error/NeverSight.md) | Ignored errors | 58 | 26 | 0 |
| [CWE-394](../../CWE-394%20Unexpected%20Return%20Value/NeverSight.md) | Unexpected return codes | 0 | 1 | 0 |
| [CWE-396](../../CWE-396%20Generic%20Exception%20Catch/NeverSight.md) | Generic exception catches | 0 | 1 | 0 |
| [CWE-397](../../CWE-397%20Generic%20Exception%20Declaration/NeverSight.md) | Generic exception declarations | 0 | 1 | 0 |
| [CWE-400](../../CWE-400%20Resource%20Exhaustion/NeverSight.md) | Resource exhaustion | 203 | 237 | 83 |
| [CWE-401](../../CWE-401%20Memory%20Leak/NeverSight.md) | Memory leaks | 994 | 551 | 17 |
| [CWE-404](../../CWE-404%20Improper%20Resource%20Release/NeverSight.md) | Resource shutdown | 1 | 1 | 0 |
| [CWE-415](../../CWE-415%20Double%20Free/NeverSight.md) | Double free | 4 | 20 | 22 |
| [CWE-416](../../CWE-416%20Use%20After%20Free/NeverSight.md) | Use after free | 32 | 31 | 33 |
| [CWE-426](../../CWE-426%20Untrusted%20Search%20Path/NeverSight.md) | Untrusted search paths | 4 | 2 | 19 |
| [CWE-427](../../CWE-427%20Uncontrolled%20Search%20Path%20Element/NeverSight.md) | Uncontrolled search path entries | 0 | 1 | 0 |
| [CWE-434](../../CWE-434%20Unrestricted%20File%20Upload/NeverSight.md) | Unrestricted file upload | 3 | 31 | 12 |
| [CWE-436](../../CWE-436%20Interpretation%20Conflict/NeverSight.md) | Conflicting interpretations | 0 | 0 | 1 |
| [CWE-444](../../CWE-444%20HTTP%20Request%20Smuggling/NeverSight.md) | HTTP request smuggling | 0 | 2 | 61 |
| [CWE-456](../../CWE-456%20Missing%20Variable%20Initialization/NeverSight.md) | Uninitialized variables | 1 | 0 | 0 |
| [CWE-457](../../CWE-457%20Uninitialized%20Variable%20Use/NeverSight.md) | Uninitialized variables | 0 | 1 | 0 |
| [CWE-460](../../CWE-460%20Missing%20Exception%20Cleanup/NeverSight.md) | Exception cleanup | 0 | 1 | 0 |
| [CWE-470](../../CWE-470%20Unsafe%20Reflection/NeverSight.md) | Unsafe reflection | 1 | 2 | 2 |
| [CWE-473](../../CWE-473%20PHP%20External%20Variable%20Modification/NeverSight.md) | Externally changed PHP variables | 0 | 0 | 1 |
| [CWE-476](../../CWE-476%20NULL%20Pointer%20Dereference/NeverSight.md) | Null pointer dereference | 25 | 27 | 4 |
| [CWE-477](../../CWE-477%20Obsolete%20Function/NeverSight.md) | Obsolete functions | 11 | 5 | 0 |
| [CWE-478](../../CWE-478%20Missing%20Default%20Case/NeverSight.md) | Missing default branch | 0 | 1 | 0 |
| [CWE-484](../../CWE-484%20Missing%20Switch%20Break/NeverSight.md) | Unintended switch fallthrough | 0 | 1 | 0 |
| [CWE-488](../../CWE-488%20Cross-Session%20Data%20Exposure/NeverSight.md) | Cross-session data exposure | 6 | 6 | 1 |
| [CWE-489](../../CWE-489%20Active%20Debug%20Code/NeverSight.md) | Debug functionality in production | 6 | 41 | 8 |
| [CWE-494](../../CWE-494%20Download%20Without%20Integrity%20Check/NeverSight.md) | Integrity of downloaded code | 4 | 2 | 0 |
| [CWE-502](../../CWE-502%20Insecure%20Deserialization/NeverSight.md) | Unsafe deserialization | 43 | 145 | 101 |
| [CWE-521](../../CWE-521%20Weak%20Password%20Requirements/NeverSight.md) | Weak password requirements | 2 | 47 | 20 |
| [CWE-522](../../CWE-522%20Insufficient%20Credential%20Protection/NeverSight.md) | Credential protection | 8 | 1 | 2 |
| [CWE-526](../../CWE-526%20Cleartext%20Environment%20Secrets/NeverSight.md) | Unencrypted secrets in environment variables | 0 | 1 | 0 |
| [CWE-532](../../CWE-532%20Sensitive%20Data%20in%20Logs/NeverSight.md) | Sensitive data in logs | 318 | 346 | 40 |
| [CWE-540](../../CWE-540%20Sensitive%20Data%20in%20Source%20Code/NeverSight.md) | Secrets in source code | 414 | 117 | 6 |
| [CWE-548](../../CWE-548%20Directory%20Listing/NeverSight.md) | Directory listing exposure | 1 | 7 | 5 |
| [CWE-550](../../CWE-550%20Sensitive%20Server%20Error%20Messages/NeverSight.md) | Sensitive server errors | 0 | 1 | 0 |
| [CWE-561](../../CWE-561%20Dead%20Code/NeverSight.md) | Dead code | 1,112 | 281 | 44 |
| [CWE-598](../../CWE-598%20Sensitive%20Data%20in%20Query%20Strings/NeverSight.md) | Secrets in URLs | 4 | 8 | 0 |
| [CWE-601](../../CWE-601%20Open%20Redirect/NeverSight.md) | Open redirects | 16 | 83 | 113 |
| [CWE-602](../../CWE-602%20Client-Side%20Security%20Enforcement/NeverSight.md) | Client-only security checks | 21 | 33 | 0 |
| [CWE-611](../../CWE-611%20XXE/NeverSight.md) | XML external entities (XXE) | 9 | 64 | 149 |
| [CWE-614](../../CWE-614%20Missing%20Secure%20Cookie%20Flag/NeverSight.md) | Secure cookie flag | 0 | 7 | 1 |
| [CWE-617](../../CWE-617%20Reachable%20Assertion/NeverSight.md) | Reachable assertions | 0 | 1 | 0 |
| [CWE-621](../../CWE-621%20Variable%20Extraction%20Error/NeverSight.md) | Variable extraction mistakes | 0 | 0 | 1 |
| [CWE-636](../../CWE-636%20Failing%20Open/NeverSight.md) | Insecure failure behavior | 0 | 2 | 0 |
| [CWE-639](../../CWE-639%20IDOR/NeverSight.md) | Object access by user-controlled ID | 62 | 187 | 312 |
| [CWE-640](../../CWE-640%20Weak%20Password%20Recovery/NeverSight.md) | Unsafe password recovery | 0 | 9 | 28 |
| [CWE-643](../../CWE-643%20XPath%20Injection/NeverSight.md) | XPath injection | 1 | 1 | 0 |
| [CWE-674](../../CWE-674%20Uncontrolled%20Recursion/NeverSight.md) | Uncontrolled recursion | 56 | 19 | 8 |
| [CWE-675](../../CWE-675%20Duplicate%20Resource%20Operation/NeverSight.md) | Accidental repeated operations | 1 | 1 | 0 |
| [CWE-703](../../CWE-703%20Improper%20Exception%20Checks%20or%20Handling/NeverSight.md) | Exceptional conditions | 0 | 1 | 0 |
| [CWE-732](../../CWE-732%20Incorrect%20Resource%20Permissions/NeverSight.md) | Incorrect resource permissions | 3 | 8 | 6 |
| [CWE-754](../../CWE-754%20Unchecked%20Exceptional%20Conditions/NeverSight.md) | Unchecked exceptional conditions | 0 | 1 | 0 |
| [CWE-755](../../CWE-755%20Improper%20Exception%20Handling/NeverSight.md) | Exception handling gaps | 0 | 1 | 0 |
| [CWE-756](../../CWE-756%20Missing%20Custom%20Error%20Page/NeverSight.md) | Missing custom error pages | 0 | 1 | 0 |
| [CWE-757](../../CWE-757%20Algorithm%20Downgrade/NeverSight.md) | Downgrade during algorithm negotiation | 0 | 0 | 1 |
| [CWE-759](../../CWE-759%20Unsalted%20Hash/NeverSight.md) | Unsalted hashes | 0 | 1 | 0 |
| [CWE-770](../../CWE-770%20Missing%20Resource%20Limits/NeverSight.md) | Unbounded resource allocation | 97 | 82 | 5 |
| [CWE-772](../../CWE-772%20Resource%20Leak/NeverSight.md) | Unreleased resources | 114 | 110 | 11 |
| [CWE-775](../../CWE-775%20File%20Descriptor%20Leak/NeverSight.md) | File handle leaks | 1 | 5 | 2 |
| [CWE-776](../../CWE-776%20XML%20Entity%20Expansion/NeverSight.md) | Recursive XML entity expansion | 0 | 0 | 1 |
| [CWE-787](../../CWE-787%20Out-of-Bounds%20Write/NeverSight.md) | Out-of-bounds write | 7 | 1 | 17 |
| [CWE-798](../../CWE-798%20Hardcoded%20Credentials/NeverSight.md) | Hard-coded credentials | 1,226 | 844 | 179 |
| [CWE-799](../../CWE-799%20Improper%20Interaction%20Frequency%20Control/NeverSight.md) | Request frequency limits | 539 | 387 | 90 |
| [CWE-807](../../CWE-807%20Untrusted%20Security%20Decision%20Input/NeverSight.md) | Security decisions using untrusted input | 0 | 2 | 0 |
| [CWE-829](../../CWE-829%20Untrusted%20Functionality%20Inclusion/NeverSight.md) | Untrusted dependencies | 39 | 39 | 51 |
| [CWE-833](../../CWE-833%20Deadlock/NeverSight.md) | Deadlocks | 92 | 66 | 1 |
| [CWE-834](../../CWE-834%20Excessive%20Iteration/NeverSight.md) | Excessive iterations | 63 | 10 | 2 |
| [CWE-835](../../CWE-835%20Infinite%20Loop/NeverSight.md) | Infinite loops | 530 | 164 | 23 |
| [CWE-837](../../CWE-837%20Improper%20Enforcement%20of%20Unique%20Actions/NeverSight.md) | Duplicate one-time actions | 100 | 32 | 2 |
| [CWE-841](../../CWE-841%20Improper%20Workflow%20Enforcement/NeverSight.md) | Workflow bypass | 1 | 5 | 33 |
| [CWE-862](../../CWE-862%20Missing%20Authorization/NeverSight.md) | Missing authorization | 57 | 111 | 29 |
| [CWE-863](../../CWE-863%20Incorrect%20Authorization/NeverSight.md) | Incorrect authorization | 4 | 37 | 43 |
| [CWE-908](../../CWE-908%20Uninitialized%20Resource%20Use/NeverSight.md) | Use before initialization | 0 | 1 | 0 |
| [CWE-915](../../CWE-915%20Mass%20Assignment/NeverSight.md) | Mass assignment | 12 | 41 | 7 |
| [CWE-916](../../CWE-916%20Weak%20Password%20Hashing/NeverSight.md) | Weak password hashing | 30 | 127 | 12 |
| [CWE-917](../../CWE-917%20Expression%20Language%20Injection/NeverSight.md) | Expression language injection | 0 | 1 | 1 |
| [CWE-918](../../CWE-918%20SSRF/NeverSight.md) | Server-side request forgery (SSRF) | 119 | 288 | 415 |
| [CWE-922](../../CWE-922%20Insecure%20Data%20Storage/NeverSight.md) | Insecure storage of secrets | 6 | 16 | 1 |
| [CWE-942](../../CWE-942%20Permissive%20Cross-Domain%20Policy/NeverSight.md) | Permissive cross-origin policies | 21 | 80 | 65 |
| [CWE-943](../../CWE-943%20Data%20Query%20Injection/NeverSight.md) | Data query injection | 19 | 68 | 59 |
| [CWE-1004](../../CWE-1004%20Missing%20HttpOnly%20Cookie%20Flag/NeverSight.md) | HttpOnly cookie flag | 89 | 221 | 21 |
| [CWE-1021](../../CWE-1021%20Clickjacking/NeverSight.md) | Clickjacking | 53 | 165 | 75 |
| [CWE-1022](../../CWE-1022%20Reverse%20Tabnabbing/NeverSight.md) | Unsafe opener access | 0 | 3 | 16 |
| [CWE-1047](../../CWE-1047%20Circular%20Dependencies/NeverSight.md) | Circular module dependencies | 98 | 70 | 0 |
| [CWE-1060](../../CWE-1060%20Inefficient%20Server%20Data%20Access/NeverSight.md) | Excessive database queries | 834 | 568 | 11 |
| [CWE-1069](../../CWE-1069%20Empty%20Exception%20Block/NeverSight.md) | Empty exception handlers | 65 | 67 | 3 |
| [CWE-1099](../../CWE-1099%20Inconsistent%20Identifier%20Naming/NeverSight.md) | Inconsistent identifiers | 12 | 9 | 1 |
| [CWE-1104](../../CWE-1104%20Unmaintained%20Third-Party%20Components/NeverSight.md) | Unmaintained dependencies | 29 | 31 | 7 |
| [CWE-1110](../../CWE-1110%20Incomplete%20Design%20Documentation/NeverSight.md) | Design documentation gaps | 6 | 0 | 0 |
| [CWE-1111](../../CWE-1111%20Incomplete%20IO%20Documentation/NeverSight.md) | Undocumented interfaces | 20 | 14 | 15 |
| [CWE-1188](../../CWE-1188%20Insecure%20Defaults/NeverSight.md) | Unsafe initialization defaults | 0 | 1 | 0 |
| [CWE-1275](../../CWE-1275%20Improper%20SameSite%20Cookie%20Attribute/NeverSight.md) | SameSite cookies | 36 | 225 | 48 |
| [CWE-1284](../../CWE-1284%20Improper%20Quantity%20Validation/NeverSight.md) | Input quantities | 7 | 3 | 0 |
| [CWE-1286](../../CWE-1286%20Improper%20Syntax%20Validation/NeverSight.md) | Input syntax | 61 | 25 | 3 |
| [CWE-1287](../../CWE-1287%20Improper%20Type%20Validation/NeverSight.md) | Input types | 0 | 1 | 1 |
| [CWE-1321](../../CWE-1321%20Prototype%20Pollution/NeverSight.md) | Prototype pollution | 20 | 63 | 66 |
| [CWE-1329](../../CWE-1329%20Non-Updateable%20Component/NeverSight.md) | Non-updatable components | 0 | 1 | 0 |
| [CWE-1333](../../CWE-1333%20ReDoS/NeverSight.md) | Regular expression denial of service | 13 | 48 | 29 |
| [CWE-1336](../../CWE-1336%20Template%20Injection/NeverSight.md) | Template injection | 14 | 76 | 141 |
| [CWE-1357](../../CWE-1357%20Insufficiently%20Trusted%20Component/NeverSight.md) | Components with uncertain trust | 0 | 1 | 0 |
| [CWE-1392](../../CWE-1392%20Default%20Credentials/NeverSight.md) | Default credentials | 19 | 39 | 45 |
| [CWE-1393](../../CWE-1393%20Default%20Password/NeverSight.md) | Default passwords | 7 | 14 | 6 |
| [CWE-1395](../../CWE-1395%20Vulnerable%20Third-Party%20Component/NeverSight.md) | Vulnerable dependencies | 201 | 290 | 71 |
| [CWE-1426](../../CWE-1426%20Improper%20AI%20Output%20Validation/NeverSight.md) | Validation of AI output | 0 | 9 | 1 |
| [CWE-1427](../../CWE-1427%20Prompt%20Injection/NeverSight.md) | Prompt injection | 707 | 338 | 118 |
| [CWE-1462](../../CWE-1462%20Improper%20Session%20Management/NeverSight.md) | Session management | 0 | 10 | 2 |
| [CWE-1463](../../CWE-1463%20Insufficient%20Session%20Timeout/NeverSight.md) | Session time limits | 2 | 6 | 1 |
| [CWE-1464](../../CWE-1464%20Improper%20Session%20Invalidation/NeverSight.md) | Session invalidation | 1 | 1 | 2 |
| [CWE-1465](../../CWE-1465%20Missing%20Session%20Invalidation%20on%20Logout/NeverSight.md) | Invalidation on logout | 0 | 2 | 1 |
| [CWE-1466](../../CWE-1466%20Active%20Sessions%20After%20Credential%20Change/NeverSight.md) | Invalidation after credential changes | 0 | 2 | 0 |
| [CWE-1469](../../CWE-1469%20Improper%20Credential%20Expiration%20Check/NeverSight.md) | Credential expiration | 25 | 28 | 4 |
| [CWE-1471](../../CWE-1471%20Parser%20Differential/NeverSight.md) | Parser differentials | 0 | 1 | 20 |
