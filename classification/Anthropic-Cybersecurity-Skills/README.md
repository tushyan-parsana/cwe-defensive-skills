# Anthropic Cybersecurity Skills by CWE

[Upstream snapshot](https://github.com/mukul975/Anthropic-Cybersecurity-Skills/tree/87435c9b130524649ac81fbc06a886d074600ba5) · [Classification index](index.json) · [Apache 2.0 license](LICENSE) · [MITRE CWE](https://cwe.mitre.org/data/downloads.html)

Threatswarm references 754 skills. All 754 paths from the [bundled snapshot](../Sectinel/README.md) are present in the 818-entry upstream index. The 64 later additions fall outside this review. The upstream framework mappings include MITRE ATT&CK and NIST CSF. CWE assignments were evaluated separately.

**408 skills matched 95 CWE IDs.** 5 cite specific CWE numbers and 403 have inferred primary matches. The index accounts for the remaining 346 under `unassigned` without forcing a CWE.

## Reuse and changes

Compared with the bundled snapshot, 751 skill bodies match after removing front matter, normalizing line endings and trimming outer whitespace. Three bodies changed. The two Kubernetes hardening guides have new attributed copies under [CWE-269](../../CWE-269%20Improper%20Privilege%20Management/Anthropic-Cybersecurity-Skills.md). The third change did not support a specific CWE assignment.

- 2 new skill files preserve the upstream bytes and include their licenses.
- 225 records link to existing copies. 27 match byte for byte and 198 match by normalized body.
- 181 records contain classification metadata only. Operational guides and documents held for further review are omitted.

## How to read the index

Explicit CWE numbers take priority. Inferred matches use skill titles, descriptions, headings, specific controls and reviewed mentions. Framework tags alone do not qualify. The first topic is the primary match. Line numbers refer to the upstream snapshot and can differ in reused copies. These labels describe topics and do not establish that a vulnerability exists.

Each source path appears once in the index. A record ID is the SHA-256 digest of the UTF-8 path relative to the upstream repository root. Content hashes use the original file bytes. Related matches may repeat a document across several folders.

Source credit goes to Mahipal Jangra and the Anthropic Cybersecurity Skills contributors.

## Browse by CWE

| CWE | Topic | New primary | New related | Existing | Classification only |
| --- | --- | ---: | ---: | ---: | ---: |
| [CWE-20](../../CWE-20%20Improper%20Input%20Validation/Anthropic-Cybersecurity-Skills.md) | Improper Input Validation | 0 | 0 | 4 | 13 |
| [CWE-22](../../CWE-22%20Path%20Traversal/Anthropic-Cybersecurity-Skills.md) | Improper Limitation of a Pathname to a Restricted Directory | 0 | 0 | 6 | 13 |
| [CWE-77](../../CWE-77%20Command%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of Special Elements used in a Command | 0 | 0 | 7 | 8 |
| [CWE-78](../../CWE-78%20OS%20Command%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of Special Elements used in an OS Command | 0 | 0 | 3 | 2 |
| [CWE-79](../../CWE-79%20XSS/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of Input During Web Page Generation | 0 | 0 | 10 | 23 |
| [CWE-89](../../CWE-89%20SQL%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of Special Elements used in an SQL Command | 0 | 0 | 18 | 22 |
| [CWE-91](../../CWE-91%20XML%20Injection/Anthropic-Cybersecurity-Skills.md) | XML Injection | 0 | 0 | 0 | 2 |
| [CWE-93](../../CWE-93%20CRLF%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of CRLF Sequences | 0 | 0 | 0 | 3 |
| [CWE-94](../../CWE-94%20Code%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Control of Generation of Code | 0 | 0 | 2 | 3 |
| [CWE-95](../../CWE-95%20Eval%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of Directives in Dynamically Evaluated Code | 0 | 0 | 1 | 1 |
| [CWE-98](../../CWE-98%20PHP%20File%20Inclusion/Anthropic-Cybersecurity-Skills.md) | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | 0 | 1 | 1 |
| [CWE-116](../../CWE-116%20Improper%20Output%20Encoding/Anthropic-Cybersecurity-Skills.md) | Improper Encoding or Escaping of Output | 0 | 0 | 0 | 3 |
| [CWE-119](../../CWE-119%20Buffer%20Bounds%20Errors/Anthropic-Cybersecurity-Skills.md) | Improper Restriction of Operations within the Bounds of a Memory Buffer | 0 | 0 | 1 | 4 |
| [CWE-121](../../CWE-121%20Stack%20Buffer%20Overflow/Anthropic-Cybersecurity-Skills.md) | Stack-based Buffer Overflow | 0 | 0 | 0 | 1 |
| [CWE-134](../../CWE-134%20Uncontrolled%20Format%20String/Anthropic-Cybersecurity-Skills.md) | Use of Externally-Controlled Format String | 0 | 0 | 0 | 1 |
| [CWE-190](../../CWE-190%20Integer%20Overflow/Anthropic-Cybersecurity-Skills.md) | Integer Overflow or Wraparound | 0 | 0 | 0 | 2 |
| [CWE-200](../../CWE-200%20Sensitive%20Information%20Exposure/Anthropic-Cybersecurity-Skills.md) | Exposure of Sensitive Information to an Unauthorized Actor | 0 | 0 | 11 | 14 |
| [CWE-209](../../CWE-209%20Sensitive%20Data%20in%20Error%20Messages/Anthropic-Cybersecurity-Skills.md) | Generation of Error Message Containing Sensitive Information | 0 | 0 | 0 | 2 |
| [CWE-212](../../CWE-212%20Incomplete%20Sensitive%20Data%20Removal/Anthropic-Cybersecurity-Skills.md) | Improper Removal of Sensitive Information Before Storage or Transfer | 0 | 0 | 2 | 0 |
| [CWE-250](../../CWE-250%20Unnecessary%20Privileges/Anthropic-Cybersecurity-Skills.md) | Execution with Unnecessary Privileges | 0 | 2 | 5 | 3 |
| [CWE-269](../../CWE-269%20Improper%20Privilege%20Management/Anthropic-Cybersecurity-Skills.md) | Improper Privilege Management | 2 | 0 | 54 | 39 |
| [CWE-284](../../CWE-284%20Improper%20Access%20Control/Anthropic-Cybersecurity-Skills.md) | Improper Access Control | 0 | 0 | 16 | 6 |
| [CWE-285](../../CWE-285%20Improper%20Authorization/Anthropic-Cybersecurity-Skills.md) | Improper Authorization | 0 | 0 | 2 | 16 |
| [CWE-287](../../CWE-287%20Improper%20Authentication/Anthropic-Cybersecurity-Skills.md) | Improper Authentication | 0 | 0 | 4 | 24 |
| [CWE-294](../../CWE-294%20Replay%20Authentication%20Bypass/Anthropic-Cybersecurity-Skills.md) | Authentication Bypass by Capture-replay | 0 | 0 | 14 | 18 |
| [CWE-295](../../CWE-295%20Improper%20Certificate%20Validation/Anthropic-Cybersecurity-Skills.md) | Improper Certificate Validation | 0 | 0 | 1 | 3 |
| [CWE-299](../../CWE-299%20Certificate%20Revocation%20Check/Anthropic-Cybersecurity-Skills.md) | Improper Check for Certificate Revocation | 0 | 0 | 2 | 0 |
| [CWE-306](../../CWE-306%20Missing%20Authentication/Anthropic-Cybersecurity-Skills.md) | Missing Authentication for Critical Functionality | 0 | 0 | 0 | 12 |
| [CWE-307](../../CWE-307%20Excessive%20Authentication%20Attempts/Anthropic-Cybersecurity-Skills.md) | Improper Restriction of Excessive Authentication Attempts | 0 | 0 | 12 | 10 |
| [CWE-308](../../CWE-308%20Single-Factor%20Authentication/Anthropic-Cybersecurity-Skills.md) | Use of Single-factor Authentication | 0 | 0 | 19 | 2 |
| [CWE-311](../../CWE-311%20Missing%20Encryption/Anthropic-Cybersecurity-Skills.md) | Missing Encryption of Sensitive Data | 0 | 0 | 4 | 1 |
| [CWE-312](../../CWE-312%20Cleartext%20Storage/Anthropic-Cybersecurity-Skills.md) | Cleartext Storage of Sensitive Information | 0 | 0 | 12 | 6 |
| [CWE-319](../../CWE-319%20Cleartext%20Transmission/Anthropic-Cybersecurity-Skills.md) | Cleartext Transmission of Sensitive Information | 0 | 0 | 2 | 4 |
| [CWE-327](../../CWE-327%20Weak%20Cryptographic%20Algorithm/Anthropic-Cybersecurity-Skills.md) | Use of a Broken or Risky Cryptographic Algorithm | 0 | 0 | 4 | 5 |
| [CWE-330](../../CWE-330%20Insufficient%20Randomness/Anthropic-Cybersecurity-Skills.md) | Use of Insufficiently Random Values | 0 | 0 | 1 | 0 |
| [CWE-338](../../CWE-338%20Weak%20PRNG/Anthropic-Cybersecurity-Skills.md) | Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) | 0 | 0 | 0 | 1 |
| [CWE-345](../../CWE-345%20Insufficient%20Data%20Authenticity%20Checks/Anthropic-Cybersecurity-Skills.md) | Insufficient Verification of Data Authenticity | 0 | 0 | 6 | 1 |
| [CWE-346](../../CWE-346%20Origin%20Validation%20Error/Anthropic-Cybersecurity-Skills.md) | Origin Validation Error | 0 | 0 | 1 | 2 |
| [CWE-347](../../CWE-347%20Improper%20Signature%20Verification/Anthropic-Cybersecurity-Skills.md) | Improper Verification of Cryptographic Signature | 0 | 0 | 11 | 4 |
| [CWE-352](../../CWE-352%20CSRF/Anthropic-Cybersecurity-Skills.md) | Cross-Site Request Forgery | 0 | 0 | 3 | 9 |
| [CWE-353](../../CWE-353%20Missing%20Integrity%20Check/Anthropic-Cybersecurity-Skills.md) | Missing Support for Integrity Check | 0 | 0 | 6 | 0 |
| [CWE-359](../../CWE-359%20Private%20Information%20Exposure/Anthropic-Cybersecurity-Skills.md) | Exposure of Private Personal Information to an Unauthorized Actor | 0 | 0 | 3 | 1 |
| [CWE-362](../../CWE-362%20Race%20Condition/Anthropic-Cybersecurity-Skills.md) | Concurrent Execution using Shared Resource with Improper Synchronization | 0 | 0 | 0 | 5 |
| [CWE-367](../../CWE-367%20TOCTOU%20Race%20Condition/Anthropic-Cybersecurity-Skills.md) | Time-of-check Time-of-use (TOCTOU) Race Condition | 0 | 0 | 0 | 1 |
| [CWE-384](../../CWE-384%20Session%20Fixation/Anthropic-Cybersecurity-Skills.md) | Session Fixation | 0 | 0 | 0 | 2 |
| [CWE-400](../../CWE-400%20Resource%20Exhaustion/Anthropic-Cybersecurity-Skills.md) | Uncontrolled Resource Consumption | 0 | 0 | 2 | 4 |
| [CWE-404](../../CWE-404%20Improper%20Resource%20Release/Anthropic-Cybersecurity-Skills.md) | Improper Resource Shutdown or Release | 0 | 0 | 0 | 1 |
| [CWE-416](../../CWE-416%20Use%20After%20Free/Anthropic-Cybersecurity-Skills.md) | Use After Free | 0 | 0 | 0 | 1 |
| [CWE-425](../../CWE-425%20Forced%20Browsing/Anthropic-Cybersecurity-Skills.md) | Direct Request | 0 | 0 | 0 | 2 |
| [CWE-426](../../CWE-426%20Untrusted%20Search%20Path/Anthropic-Cybersecurity-Skills.md) | Untrusted Search Path | 0 | 0 | 2 | 4 |
| [CWE-434](../../CWE-434%20Unrestricted%20File%20Upload/Anthropic-Cybersecurity-Skills.md) | Unrestricted Upload of File with Dangerous Type | 0 | 0 | 0 | 1 |
| [CWE-441](../../CWE-441%20Unintended%20Proxy/Anthropic-Cybersecurity-Skills.md) | Unintended Proxy or Intermediary | 0 | 0 | 0 | 1 |
| [CWE-444](../../CWE-444%20HTTP%20Request%20Smuggling/Anthropic-Cybersecurity-Skills.md) | Inconsistent Interpretation of HTTP Requests | 0 | 0 | 0 | 2 |
| [CWE-457](../../CWE-457%20Uninitialized%20Variable%20Use/Anthropic-Cybersecurity-Skills.md) | Use of Uninitialized Variable | 0 | 0 | 0 | 1 |
| [CWE-502](../../CWE-502%20Insecure%20Deserialization/Anthropic-Cybersecurity-Skills.md) | Deserialization of Untrusted Data | 0 | 0 | 4 | 2 |
| [CWE-521](../../CWE-521%20Weak%20Password%20Requirements/Anthropic-Cybersecurity-Skills.md) | Weak Password Requirements | 0 | 0 | 1 | 5 |
| [CWE-522](../../CWE-522%20Insufficient%20Credential%20Protection/Anthropic-Cybersecurity-Skills.md) | Insufficiently Protected Credentials | 0 | 0 | 14 | 16 |
| [CWE-532](../../CWE-532%20Sensitive%20Data%20in%20Logs/Anthropic-Cybersecurity-Skills.md) | Insertion of Sensitive Information into Log File | 0 | 0 | 0 | 1 |
| [CWE-552](../../CWE-552%20Externally%20Accessible%20Files/Anthropic-Cybersecurity-Skills.md) | Files or Directories Accessible to External Parties | 0 | 0 | 0 | 1 |
| [CWE-598](../../CWE-598%20Sensitive%20Data%20in%20Query%20Strings/Anthropic-Cybersecurity-Skills.md) | Use of HTTP Request With Sensitive Query String | 0 | 0 | 0 | 4 |
| [CWE-601](../../CWE-601%20Open%20Redirect/Anthropic-Cybersecurity-Skills.md) | URL Redirection to Untrusted Site | 0 | 0 | 0 | 4 |
| [CWE-611](../../CWE-611%20XXE/Anthropic-Cybersecurity-Skills.md) | Improper Restriction of XML External Entity Reference | 0 | 0 | 3 | 3 |
| [CWE-614](../../CWE-614%20Missing%20Secure%20Cookie%20Flag/Anthropic-Cybersecurity-Skills.md) | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | 0 | 0 | 1 | 0 |
| [CWE-639](../../CWE-639%20IDOR/Anthropic-Cybersecurity-Skills.md) | Authorization Bypass Through User-Controlled Key | 0 | 0 | 3 | 13 |
| [CWE-640](../../CWE-640%20Weak%20Password%20Recovery/Anthropic-Cybersecurity-Skills.md) | Weak Password Recovery Mechanism for Forgotten Password | 0 | 0 | 0 | 1 |
| [CWE-643](../../CWE-643%20XPath%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of Data within XPath Expressions | 0 | 0 | 0 | 2 |
| [CWE-653](../../CWE-653%20Improper%20Isolation/Anthropic-Cybersecurity-Skills.md) | Improper Isolation or Compartmentalization | 0 | 2 | 16 | 5 |
| [CWE-668](../../CWE-668%20Exposure%20to%20the%20Wrong%20Sphere/Anthropic-Cybersecurity-Skills.md) | Exposure of Resource to Wrong Sphere | 0 | 0 | 9 | 4 |
| [CWE-732](../../CWE-732%20Incorrect%20Resource%20Permissions/Anthropic-Cybersecurity-Skills.md) | Incorrect Permission Assignment for Critical Resource | 0 | 0 | 7 | 6 |
| [CWE-770](../../CWE-770%20Missing%20Resource%20Limits/Anthropic-Cybersecurity-Skills.md) | Allocation of Resources Without Limits or Throttling | 0 | 0 | 14 | 18 |
| [CWE-776](../../CWE-776%20XML%20Entity%20Expansion/Anthropic-Cybersecurity-Skills.md) | Improper Restriction of Recursive Entity References in DTDs | 0 | 0 | 0 | 2 |
| [CWE-778](../../CWE-778%20Insufficient%20Logging/Anthropic-Cybersecurity-Skills.md) | Insufficient Logging | 0 | 0 | 22 | 4 |
| [CWE-798](../../CWE-798%20Hardcoded%20Credentials/Anthropic-Cybersecurity-Skills.md) | Use of Hard-coded Credentials | 0 | 0 | 6 | 10 |
| [CWE-829](../../CWE-829%20Untrusted%20Functionality%20Inclusion/Anthropic-Cybersecurity-Skills.md) | Inclusion of Functionality from Untrusted Control Sphere | 0 | 0 | 2 | 1 |
| [CWE-841](../../CWE-841%20Improper%20Workflow%20Enforcement/Anthropic-Cybersecurity-Skills.md) | Improper Enforcement of Behavioral Workflow | 0 | 0 | 0 | 1 |
| [CWE-843](../../CWE-843%20Type%20Confusion/Anthropic-Cybersecurity-Skills.md) | Access of Resource Using Incompatible Type | 0 | 0 | 0 | 2 |
| [CWE-862](../../CWE-862%20Missing%20Authorization/Anthropic-Cybersecurity-Skills.md) | Missing Authorization | 0 | 0 | 0 | 1 |
| [CWE-915](../../CWE-915%20Mass%20Assignment/Anthropic-Cybersecurity-Skills.md) | Improperly Controlled Modification of Dynamically-Determined Object Attributes | 0 | 0 | 2 | 8 |
| [CWE-916](../../CWE-916%20Weak%20Password%20Hashing/Anthropic-Cybersecurity-Skills.md) | Use of Password Hash With Insufficient Computational Effort | 0 | 0 | 1 | 1 |
| [CWE-918](../../CWE-918%20SSRF/Anthropic-Cybersecurity-Skills.md) | Server-Side Request Forgery | 0 | 0 | 5 | 13 |
| [CWE-939](../../CWE-939%20Custom%20URL%20Scheme%20Authorization/Anthropic-Cybersecurity-Skills.md) | Improper Authorization in Handler for Custom URL Scheme | 0 | 0 | 0 | 1 |
| [CWE-942](../../CWE-942%20Permissive%20Cross-Domain%20Policy/Anthropic-Cybersecurity-Skills.md) | Permissive Cross-domain Security Policy with Untrusted Domains | 0 | 0 | 0 | 1 |
| [CWE-943](../../CWE-943%20Data%20Query%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of Special Elements in Data Query Logic | 0 | 0 | 1 | 3 |
| [CWE-1004](../../CWE-1004%20Missing%20HttpOnly%20Cookie%20Flag/Anthropic-Cybersecurity-Skills.md) | Sensitive Cookie Without 'HttpOnly' Flag | 0 | 0 | 0 | 1 |
| [CWE-1021](../../CWE-1021%20Clickjacking/Anthropic-Cybersecurity-Skills.md) | Improper Restriction of Rendered UI Layers or Frames | 0 | 0 | 1 | 2 |
| [CWE-1188](../../CWE-1188%20Insecure%20Defaults/Anthropic-Cybersecurity-Skills.md) | Initialization of a Resource with an Insecure Default | 0 | 0 | 1 | 1 |
| [CWE-1275](../../CWE-1275%20Improper%20SameSite%20Cookie%20Attribute/Anthropic-Cybersecurity-Skills.md) | Sensitive Cookie with Improper SameSite Attribute | 0 | 0 | 0 | 2 |
| [CWE-1321](../../CWE-1321%20Prototype%20Pollution/Anthropic-Cybersecurity-Skills.md) | Improperly Controlled Modification of Object Prototype Attributes | 0 | 0 | 0 | 2 |
| [CWE-1336](../../CWE-1336%20Template%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of Special Elements Used in a Template Engine | 0 | 0 | 0 | 5 |
| [CWE-1385](../../CWE-1385%20Missing%20WebSocket%20Origin%20Validation/Anthropic-Cybersecurity-Skills.md) | Missing Origin Validation in WebSockets | 0 | 0 | 0 | 2 |
| [CWE-1392](../../CWE-1392%20Default%20Credentials/Anthropic-Cybersecurity-Skills.md) | Use of Default Credentials | 0 | 0 | 0 | 9 |
| [CWE-1393](../../CWE-1393%20Default%20Password/Anthropic-Cybersecurity-Skills.md) | Use of Default Password | 0 | 0 | 0 | 1 |
| [CWE-1395](../../CWE-1395%20Vulnerable%20Third-Party%20Component/Anthropic-Cybersecurity-Skills.md) | Dependency on Vulnerable Third-Party Component | 0 | 0 | 5 | 5 |
| [CWE-1427](../../CWE-1427%20Prompt%20Injection/Anthropic-Cybersecurity-Skills.md) | Improper Neutralization of Input Used for LLM Prompting | 0 | 0 | 1 | 1 |
| [CWE-1472](../../CWE-1472%20Long-Lived%20Credential/Anthropic-Cybersecurity-Skills.md) | Generation of Credential with Long Expiration | 0 | 0 | 1 | 1 |
