# Sectinel skills by CWE

[Source snapshot](https://github.com/Mikaru0Mystic/sectinel/tree/08c75b91a328f8cafe481cfc5d5cbfb7f9d356d0) · [Classification index](index.json) · [MITRE CWE 5.1](https://cwe.mitre.org/data/downloads.html)

Of 785 skill paths, 450 have a CWE classification. The assignments cover 113 CWE IDs. 9 source paths cite a specific CWE and 441 have inferred primary matches. 335 had insufficient evidence and are excluded.

## What the import contains

- 37 new skill files retain their original bytes.
- 30 source files match existing files byte for byte.
- 215 more have the same Markdown body after removing front matter, normalizing line endings and trimming outer whitespace. Their links point to existing copies. Headers and line numbers can differ.
- 168 records retain their assignments without the skill text. Screening held these files for potential offensive procedures or further content review. The record ID is the SHA-256 digest of the exact UTF-8 source path.

Counts refer to paths. The same overview appears in two locations and contributes two records. Related topics link to the primary copy. Each source path can appear in several rows.

## How to read the assignments

Explicit CWE references, including grouped numbers, take priority. Inferred matches use the title, description, headings, repeated mentions or specific preventive controls. The first topic determines the primary classification. Line numbers refer to the one-based source lines. Inferences describe topics and may include incidental mentions. They do not establish the presence of a vulnerability.

CWE-16 and CWE-613 appear under other references because they are not current weakness entries. Git blob IDs and SHA-256 fields refer to the Sectinel snapshot. Existing copies have their own Git blob IDs in the index.

## Credits

The Sectinel authors bundle skills by Mahipal Jangra, Bri Russell and AgriciDaniel. The [upstream credits](ATTRIBUTIONS.md), [Sectinel license](LICENSE), [notice](NOTICE) and licenses for [Anthropic Cybersecurity Skills](arsenal/Anthropic-Cybersecurity-Skills/LICENSE), [Cybersecurity Skills](arsenal/cybersecurity-skills/LICENSE) and [Claude Cybersecurity](arsenal/claude-cybersecurity/LICENSE) accompany this import. Review third-party instructions before use.

## Browse by CWE

| CWE | Topic | New primary | New related | Existing | Classification only |
| --- | --- | ---: | ---: | ---: | ---: |
| [CWE-20](../../CWE-20%20Improper%20Input%20Validation/Sectinel.md) | Improper Input Validation | 0 | 0 | 6 | 13 |
| [CWE-22](../../CWE-22%20Path%20Traversal/Sectinel.md) | Improper Limitation of a Pathname to a Restricted Directory | 0 | 0 | 11 | 21 |
| [CWE-77](../../CWE-77%20Command%20Injection/Sectinel.md) | Improper Neutralization of Special Elements used in a Command | 0 | 0 | 12 | 16 |
| [CWE-78](../../CWE-78%20OS%20Command%20Injection/Sectinel.md) | Improper Neutralization of Special Elements used in an OS Command | 0 | 0 | 4 | 3 |
| [CWE-79](../../CWE-79%20XSS/Sectinel.md) | Improper Neutralization of Input During Web Page Generation | 0 | 0 | 24 | 32 |
| [CWE-89](../../CWE-89%20SQL%20Injection/Sectinel.md) | Improper Neutralization of Special Elements used in an SQL Command | 0 | 0 | 31 | 27 |
| [CWE-90](../../CWE-90%20LDAP%20Injection/Sectinel.md) | Improper Neutralization of Special Elements used in an LDAP Query | 0 | 0 | 1 | 0 |
| [CWE-91](../../CWE-91%20XML%20Injection/Sectinel.md) | XML Injection | 0 | 0 | 0 | 3 |
| [CWE-93](../../CWE-93%20CRLF%20Injection/Sectinel.md) | Improper Neutralization of CRLF Sequences | 0 | 0 | 0 | 3 |
| [CWE-94](../../CWE-94%20Code%20Injection/Sectinel.md) | Improper Control of Generation of Code | 0 | 0 | 7 | 4 |
| [CWE-95](../../CWE-95%20Eval%20Injection/Sectinel.md) | Improper Neutralization of Directives in Dynamically Evaluated Code | 0 | 0 | 1 | 2 |
| [CWE-98](../../CWE-98%20PHP%20File%20Inclusion/Sectinel.md) | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | 0 | 2 | 1 |
| [CWE-116](../../CWE-116%20Improper%20Output%20Encoding/Sectinel.md) | Improper Encoding or Escaping of Output | 0 | 0 | 0 | 3 |
| [CWE-119](../../CWE-119%20Buffer%20Bounds%20Errors/Sectinel.md) | Improper Restriction of Operations within the Bounds of a Memory Buffer | 0 | 0 | 7 | 5 |
| [CWE-121](../../CWE-121%20Stack%20Buffer%20Overflow/Sectinel.md) | Stack-based Buffer Overflow | 0 | 0 | 0 | 1 |
| [CWE-122](../../CWE-122%20Heap%20Buffer%20Overflow/Sectinel.md) | Heap-based Buffer Overflow | 0 | 0 | 1 | 0 |
| [CWE-134](../../CWE-134%20Uncontrolled%20Format%20String/Sectinel.md) | Use of Externally-Controlled Format String | 0 | 0 | 0 | 1 |
| [CWE-190](../../CWE-190%20Integer%20Overflow/Sectinel.md) | Integer Overflow or Wraparound | 0 | 0 | 0 | 4 |
| [CWE-200](../../CWE-200%20Sensitive%20Information%20Exposure/Sectinel.md) | Exposure of Sensitive Information to an Unauthorized Actor | 1 | 0 | 14 | 29 |
| [CWE-208](../../CWE-208%20Timing%20Side%20Channel/Sectinel.md) | Observable Timing Discrepancy | 0 | 0 | 1 | 1 |
| [CWE-209](../../CWE-209%20Sensitive%20Data%20in%20Error%20Messages/Sectinel.md) | Generation of Error Message Containing Sensitive Information | 0 | 0 | 2 | 3 |
| [CWE-212](../../CWE-212%20Incomplete%20Sensitive%20Data%20Removal/Sectinel.md) | Improper Removal of Sensitive Information Before Storage or Transfer | 0 | 0 | 3 | 0 |
| [CWE-223](../../CWE-223%20Missing%20Security%20Information/Sectinel.md) | Omission of Security-relevant Information | 0 | 0 | 0 | 2 |
| [CWE-250](../../CWE-250%20Unnecessary%20Privileges/Sectinel.md) | Execution with Unnecessary Privileges | 0 | 0 | 7 | 2 |
| [CWE-259](../../CWE-259%20Hardcoded%20Password/Sectinel.md) | Use of Hard-coded Password | 0 | 0 | 1 | 2 |
| [CWE-269](../../CWE-269%20Improper%20Privilege%20Management/Sectinel.md) | Improper Privilege Management | 8 | 1 | 72 | 50 |
| [CWE-276](../../CWE-276%20Incorrect%20Default%20Permissions/Sectinel.md) | Incorrect Default Permissions | 0 | 0 | 1 | 0 |
| [CWE-284](../../CWE-284%20Improper%20Access%20Control/Sectinel.md) | Improper Access Control | 6 | 0 | 8 | 9 |
| [CWE-285](../../CWE-285%20Improper%20Authorization/Sectinel.md) | Improper Authorization | 0 | 0 | 4 | 19 |
| [CWE-287](../../CWE-287%20Improper%20Authentication/Sectinel.md) | Improper Authentication | 0 | 0 | 11 | 41 |
| [CWE-294](../../CWE-294%20Replay%20Authentication%20Bypass/Sectinel.md) | Authentication Bypass by Capture-replay | 0 | 0 | 28 | 20 |
| [CWE-295](../../CWE-295%20Improper%20Certificate%20Validation/Sectinel.md) | Improper Certificate Validation | 1 | 0 | 0 | 3 |
| [CWE-299](../../CWE-299%20Certificate%20Revocation%20Check/Sectinel.md) | Improper Check for Certificate Revocation | 0 | 0 | 2 | 0 |
| [CWE-306](../../CWE-306%20Missing%20Authentication/Sectinel.md) | Missing Authentication for Critical Functionality | 0 | 0 | 6 | 19 |
| [CWE-307](../../CWE-307%20Excessive%20Authentication%20Attempts/Sectinel.md) | Improper Restriction of Excessive Authentication Attempts | 1 | 1 | 23 | 19 |
| [CWE-308](../../CWE-308%20Single-Factor%20Authentication/Sectinel.md) | Use of Single-factor Authentication | 0 | 0 | 16 | 2 |
| [CWE-311](../../CWE-311%20Missing%20Encryption/Sectinel.md) | Missing Encryption of Sensitive Data | 1 | 0 | 4 | 1 |
| [CWE-312](../../CWE-312%20Cleartext%20Storage/Sectinel.md) | Cleartext Storage of Sensitive Information | 2 | 0 | 15 | 5 |
| [CWE-319](../../CWE-319%20Cleartext%20Transmission/Sectinel.md) | Cleartext Transmission of Sensitive Information | 0 | 0 | 3 | 3 |
| [CWE-321](../../CWE-321%20Hardcoded%20Cryptographic%20Key/Sectinel.md) | Use of Hard-coded Cryptographic Key | 0 | 0 | 0 | 1 |
| [CWE-326](../../CWE-326%20Inadequate%20Encryption%20Strength/Sectinel.md) | Inadequate Encryption Strength | 0 | 0 | 1 | 0 |
| [CWE-327](../../CWE-327%20Weak%20Cryptographic%20Algorithm/Sectinel.md) | Use of a Broken or Risky Cryptographic Algorithm | 0 | 0 | 5 | 11 |
| [CWE-328](../../CWE-328%20Weak%20Hash/Sectinel.md) | Use of Weak Hash | 0 | 0 | 2 | 2 |
| [CWE-330](../../CWE-330%20Insufficient%20Randomness/Sectinel.md) | Use of Insufficiently Random Values | 0 | 0 | 1 | 0 |
| [CWE-331](../../CWE-331%20Insufficient%20Entropy/Sectinel.md) | Insufficient Entropy | 0 | 0 | 0 | 2 |
| [CWE-338](../../CWE-338%20Weak%20PRNG/Sectinel.md) | Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) | 0 | 0 | 0 | 1 |
| [CWE-345](../../CWE-345%20Insufficient%20Data%20Authenticity%20Checks/Sectinel.md) | Insufficient Verification of Data Authenticity | 3 | 0 | 2 | 3 |
| [CWE-346](../../CWE-346%20Origin%20Validation%20Error/Sectinel.md) | Origin Validation Error | 1 | 0 | 0 | 2 |
| [CWE-347](../../CWE-347%20Improper%20Signature%20Verification/Sectinel.md) | Improper Verification of Cryptographic Signature | 4 | 0 | 7 | 4 |
| [CWE-352](../../CWE-352%20CSRF/Sectinel.md) | Cross-Site Request Forgery | 0 | 0 | 10 | 18 |
| [CWE-353](../../CWE-353%20Missing%20Integrity%20Check/Sectinel.md) | Missing Support for Integrity Check | 2 | 1 | 1 | 0 |
| [CWE-359](../../CWE-359%20Private%20Information%20Exposure/Sectinel.md) | Exposure of Private Personal Information to an Unauthorized Actor | 0 | 1 | 5 | 3 |
| [CWE-362](../../CWE-362%20Race%20Condition/Sectinel.md) | Concurrent Execution using Shared Resource with Improper Synchronization | 0 | 0 | 0 | 9 |
| [CWE-367](../../CWE-367%20TOCTOU%20Race%20Condition/Sectinel.md) | Time-of-check Time-of-use (TOCTOU) Race Condition | 0 | 0 | 1 | 5 |
| [CWE-384](../../CWE-384%20Session%20Fixation/Sectinel.md) | Session Fixation | 0 | 0 | 0 | 5 |
| [CWE-390](../../CWE-390%20Ignored%20Error/Sectinel.md) | Detection of Error Condition Without Action | 0 | 0 | 1 | 0 |
| [CWE-400](../../CWE-400%20Resource%20Exhaustion/Sectinel.md) | Uncontrolled Resource Consumption | 0 | 0 | 8 | 7 |
| [CWE-404](../../CWE-404%20Improper%20Resource%20Release/Sectinel.md) | Improper Resource Shutdown or Release | 0 | 0 | 0 | 1 |
| [CWE-416](../../CWE-416%20Use%20After%20Free/Sectinel.md) | Use After Free | 0 | 0 | 0 | 1 |
| [CWE-425](../../CWE-425%20Forced%20Browsing/Sectinel.md) | Direct Request | 0 | 0 | 0 | 3 |
| [CWE-426](../../CWE-426%20Untrusted%20Search%20Path/Sectinel.md) | Untrusted Search Path | 0 | 0 | 7 | 4 |
| [CWE-434](../../CWE-434%20Unrestricted%20File%20Upload/Sectinel.md) | Unrestricted Upload of File with Dangerous Type | 0 | 0 | 0 | 3 |
| [CWE-441](../../CWE-441%20Unintended%20Proxy/Sectinel.md) | Unintended Proxy or Intermediary | 0 | 0 | 0 | 1 |
| [CWE-444](../../CWE-444%20HTTP%20Request%20Smuggling/Sectinel.md) | Inconsistent Interpretation of HTTP Requests | 0 | 0 | 0 | 2 |
| [CWE-457](../../CWE-457%20Uninitialized%20Variable%20Use/Sectinel.md) | Use of Uninitialized Variable | 0 | 0 | 0 | 1 |
| [CWE-502](../../CWE-502%20Insecure%20Deserialization/Sectinel.md) | Deserialization of Untrusted Data | 0 | 0 | 7 | 5 |
| [CWE-521](../../CWE-521%20Weak%20Password%20Requirements/Sectinel.md) | Weak Password Requirements | 0 | 0 | 5 | 10 |
| [CWE-522](../../CWE-522%20Insufficient%20Credential%20Protection/Sectinel.md) | Insufficiently Protected Credentials | 0 | 0 | 25 | 16 |
| [CWE-532](../../CWE-532%20Sensitive%20Data%20in%20Logs/Sectinel.md) | Insertion of Sensitive Information into Log File | 0 | 0 | 2 | 1 |
| [CWE-548](../../CWE-548%20Directory%20Listing/Sectinel.md) | Exposure of Information Through Directory Listing | 0 | 0 | 0 | 1 |
| [CWE-552](../../CWE-552%20Externally%20Accessible%20Files/Sectinel.md) | Files or Directories Accessible to External Parties | 0 | 0 | 0 | 3 |
| [CWE-598](../../CWE-598%20Sensitive%20Data%20in%20Query%20Strings/Sectinel.md) | Use of HTTP Request With Sensitive Query String | 0 | 0 | 1 | 8 |
| [CWE-601](../../CWE-601%20Open%20Redirect/Sectinel.md) | URL Redirection to Untrusted Site | 0 | 0 | 3 | 7 |
| [CWE-611](../../CWE-611%20XXE/Sectinel.md) | Improper Restriction of XML External Entity Reference | 0 | 0 | 4 | 8 |
| [CWE-614](../../CWE-614%20Missing%20Secure%20Cookie%20Flag/Sectinel.md) | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | 0 | 0 | 1 | 0 |
| [CWE-639](../../CWE-639%20IDOR/Sectinel.md) | Authorization Bypass Through User-Controlled Key | 0 | 0 | 7 | 19 |
| [CWE-640](../../CWE-640%20Weak%20Password%20Recovery/Sectinel.md) | Weak Password Recovery Mechanism for Forgotten Password | 0 | 0 | 0 | 1 |
| [CWE-643](../../CWE-643%20XPath%20Injection/Sectinel.md) | Improper Neutralization of Data within XPath Expressions | 0 | 0 | 0 | 2 |
| [CWE-653](../../CWE-653%20Improper%20Isolation/Sectinel.md) | Improper Isolation or Compartmentalization | 6 | 0 | 17 | 7 |
| [CWE-668](../../CWE-668%20Exposure%20to%20the%20Wrong%20Sphere/Sectinel.md) | Exposure of Resource to Wrong Sphere | 0 | 0 | 14 | 7 |
| [CWE-732](../../CWE-732%20Incorrect%20Resource%20Permissions/Sectinel.md) | Incorrect Permission Assignment for Critical Resource | 0 | 0 | 16 | 11 |
| [CWE-770](../../CWE-770%20Missing%20Resource%20Limits/Sectinel.md) | Allocation of Resources Without Limits or Throttling | 0 | 0 | 20 | 21 |
| [CWE-776](../../CWE-776%20XML%20Entity%20Expansion/Sectinel.md) | Improper Restriction of Recursive Entity References in DTDs | 0 | 0 | 0 | 3 |
| [CWE-778](../../CWE-778%20Insufficient%20Logging/Sectinel.md) | Insufficient Logging | 0 | 0 | 23 | 6 |
| [CWE-787](../../CWE-787%20Out-of-Bounds%20Write/Sectinel.md) | Out-of-bounds Write | 0 | 0 | 0 | 1 |
| [CWE-798](../../CWE-798%20Hardcoded%20Credentials/Sectinel.md) | Use of Hard-coded Credentials | 0 | 0 | 14 | 14 |
| [CWE-829](../../CWE-829%20Untrusted%20Functionality%20Inclusion/Sectinel.md) | Inclusion of Functionality from Untrusted Control Sphere | 1 | 0 | 4 | 3 |
| [CWE-841](../../CWE-841%20Improper%20Workflow%20Enforcement/Sectinel.md) | Improper Enforcement of Behavioral Workflow | 0 | 0 | 0 | 4 |
| [CWE-843](../../CWE-843%20Type%20Confusion/Sectinel.md) | Access of Resource Using Incompatible Type | 0 | 0 | 0 | 4 |
| [CWE-862](../../CWE-862%20Missing%20Authorization/Sectinel.md) | Missing Authorization | 0 | 0 | 1 | 5 |
| [CWE-863](../../CWE-863%20Incorrect%20Authorization/Sectinel.md) | Incorrect Authorization | 0 | 0 | 0 | 2 |
| [CWE-915](../../CWE-915%20Mass%20Assignment/Sectinel.md) | Improperly Controlled Modification of Dynamically-Determined Object Attributes | 0 | 0 | 6 | 11 |
| [CWE-916](../../CWE-916%20Weak%20Password%20Hashing/Sectinel.md) | Use of Password Hash With Insufficient Computational Effort | 0 | 0 | 3 | 1 |
| [CWE-918](../../CWE-918%20SSRF/Sectinel.md) | Server-Side Request Forgery | 0 | 0 | 14 | 19 |
| [CWE-939](../../CWE-939%20Custom%20URL%20Scheme%20Authorization/Sectinel.md) | Improper Authorization in Handler for Custom URL Scheme | 0 | 0 | 0 | 1 |
| [CWE-942](../../CWE-942%20Permissive%20Cross-Domain%20Policy/Sectinel.md) | Permissive Cross-domain Security Policy with Untrusted Domains | 0 | 0 | 2 | 3 |
| [CWE-943](../../CWE-943%20Data%20Query%20Injection/Sectinel.md) | Improper Neutralization of Special Elements in Data Query Logic | 0 | 0 | 3 | 5 |
| [CWE-1004](../../CWE-1004%20Missing%20HttpOnly%20Cookie%20Flag/Sectinel.md) | Sensitive Cookie Without 'HttpOnly' Flag | 0 | 0 | 0 | 1 |
| [CWE-1021](../../CWE-1021%20Clickjacking/Sectinel.md) | Improper Restriction of Rendered UI Layers or Frames | 0 | 0 | 2 | 2 |
| [CWE-1104](../../CWE-1104%20Unmaintained%20Third-Party%20Components/Sectinel.md) | Use of Unmaintained Third Party Components | 0 | 0 | 2 | 0 |
| [CWE-1188](../../CWE-1188%20Insecure%20Defaults/Sectinel.md) | Initialization of a Resource with an Insecure Default | 0 | 0 | 1 | 3 |
| [CWE-1275](../../CWE-1275%20Improper%20SameSite%20Cookie%20Attribute/Sectinel.md) | Sensitive Cookie with Improper SameSite Attribute | 0 | 0 | 0 | 3 |
| [CWE-1321](../../CWE-1321%20Prototype%20Pollution/Sectinel.md) | Improperly Controlled Modification of Object Prototype Attributes | 0 | 0 | 2 | 2 |
| [CWE-1333](../../CWE-1333%20ReDoS/Sectinel.md) | Inefficient Regular Expression Complexity | 0 | 0 | 2 | 0 |
| [CWE-1336](../../CWE-1336%20Template%20Injection/Sectinel.md) | Improper Neutralization of Special Elements Used in a Template Engine | 0 | 0 | 2 | 7 |
| [CWE-1385](../../CWE-1385%20Missing%20WebSocket%20Origin%20Validation/Sectinel.md) | Missing Origin Validation in WebSockets | 0 | 0 | 0 | 2 |
| [CWE-1390](../../CWE-1390%20Weak%20Authentication/Sectinel.md) | Weak Authentication | 0 | 0 | 0 | 1 |
| [CWE-1392](../../CWE-1392%20Default%20Credentials/Sectinel.md) | Use of Default Credentials | 0 | 0 | 1 | 12 |
| [CWE-1393](../../CWE-1393%20Default%20Password/Sectinel.md) | Use of Default Password | 0 | 0 | 1 | 1 |
| [CWE-1395](../../CWE-1395%20Vulnerable%20Third-Party%20Component/Sectinel.md) | Dependency on Vulnerable Third-Party Component | 0 | 1 | 8 | 3 |
| [CWE-1427](../../CWE-1427%20Prompt%20Injection/Sectinel.md) | Improper Neutralization of Input Used for LLM Prompting | 0 | 0 | 4 | 3 |
| [CWE-1465](../../CWE-1465%20Missing%20Session%20Invalidation%20on%20Logout/Sectinel.md) | Improper Session Invalidation after User Logout | 0 | 0 | 0 | 1 |
| [CWE-1472](../../CWE-1472%20Long-Lived%20Credential/Sectinel.md) | Generation of Credential with Long Expiration | 0 | 0 | 4 | 4 |
