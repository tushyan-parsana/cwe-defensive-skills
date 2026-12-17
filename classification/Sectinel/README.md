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
| [CWE-20](../../CWE-20/Sectinel.md) | Improper Input Validation | 0 | 0 | 6 | 13 |
| [CWE-22](../../CWE-22/Sectinel.md) | Improper Limitation of a Pathname to a Restricted Directory | 0 | 0 | 11 | 21 |
| [CWE-77](../../CWE-77/Sectinel.md) | Improper Neutralization of Special Elements used in a Command | 0 | 0 | 12 | 16 |
| [CWE-78](../../CWE-78/Sectinel.md) | Improper Neutralization of Special Elements used in an OS Command | 0 | 0 | 4 | 3 |
| [CWE-79](../../CWE-79/Sectinel.md) | Improper Neutralization of Input During Web Page Generation | 0 | 0 | 24 | 32 |
| [CWE-89](../../CWE-89/Sectinel.md) | Improper Neutralization of Special Elements used in an SQL Command | 0 | 0 | 31 | 27 |
| [CWE-90](../../CWE-90/Sectinel.md) | Improper Neutralization of Special Elements used in an LDAP Query | 0 | 0 | 1 | 0 |
| [CWE-91](../../CWE-91/Sectinel.md) | XML Injection | 0 | 0 | 0 | 3 |
| [CWE-93](../../CWE-93/Sectinel.md) | Improper Neutralization of CRLF Sequences | 0 | 0 | 0 | 3 |
| [CWE-94](../../CWE-94/Sectinel.md) | Improper Control of Generation of Code | 0 | 0 | 7 | 4 |
| [CWE-95](../../CWE-95/Sectinel.md) | Improper Neutralization of Directives in Dynamically Evaluated Code | 0 | 0 | 1 | 2 |
| [CWE-98](../../CWE-98/Sectinel.md) | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | 0 | 2 | 1 |
| [CWE-116](../../CWE-116/Sectinel.md) | Improper Encoding or Escaping of Output | 0 | 0 | 0 | 3 |
| [CWE-119](../../CWE-119/Sectinel.md) | Improper Restriction of Operations within the Bounds of a Memory Buffer | 0 | 0 | 7 | 5 |
| [CWE-121](../../CWE-121/Sectinel.md) | Stack-based Buffer Overflow | 0 | 0 | 0 | 1 |
| [CWE-122](../../CWE-122/Sectinel.md) | Heap-based Buffer Overflow | 0 | 0 | 1 | 0 |
| [CWE-134](../../CWE-134/Sectinel.md) | Use of Externally-Controlled Format String | 0 | 0 | 0 | 1 |
| [CWE-190](../../CWE-190/Sectinel.md) | Integer Overflow or Wraparound | 0 | 0 | 0 | 4 |
| [CWE-200](../../CWE-200/Sectinel.md) | Exposure of Sensitive Information to an Unauthorized Actor | 1 | 0 | 14 | 29 |
| [CWE-208](../../CWE-208/Sectinel.md) | Observable Timing Discrepancy | 0 | 0 | 1 | 1 |
| [CWE-209](../../CWE-209/Sectinel.md) | Generation of Error Message Containing Sensitive Information | 0 | 0 | 2 | 3 |
| [CWE-212](../../CWE-212/Sectinel.md) | Improper Removal of Sensitive Information Before Storage or Transfer | 0 | 0 | 3 | 0 |
| [CWE-223](../../CWE-223/Sectinel.md) | Omission of Security-relevant Information | 0 | 0 | 0 | 2 |
| [CWE-250](../../CWE-250/Sectinel.md) | Execution with Unnecessary Privileges | 0 | 0 | 7 | 2 |
| [CWE-259](../../CWE-259/Sectinel.md) | Use of Hard-coded Password | 0 | 0 | 1 | 2 |
| [CWE-269](../../CWE-269/Sectinel.md) | Improper Privilege Management | 8 | 1 | 72 | 50 |
| [CWE-276](../../CWE-276/Sectinel.md) | Incorrect Default Permissions | 0 | 0 | 1 | 0 |
| [CWE-284](../../CWE-284/Sectinel.md) | Improper Access Control | 6 | 0 | 8 | 9 |
| [CWE-285](../../CWE-285/Sectinel.md) | Improper Authorization | 0 | 0 | 4 | 19 |
| [CWE-287](../../CWE-287/Sectinel.md) | Improper Authentication | 0 | 0 | 11 | 41 |
| [CWE-294](../../CWE-294/Sectinel.md) | Authentication Bypass by Capture-replay | 0 | 0 | 28 | 20 |
| [CWE-295](../../CWE-295/Sectinel.md) | Improper Certificate Validation | 1 | 0 | 0 | 3 |
| [CWE-299](../../CWE-299/Sectinel.md) | Improper Check for Certificate Revocation | 0 | 0 | 2 | 0 |
| [CWE-306](../../CWE-306/Sectinel.md) | Missing Authentication for Critical Functionality | 0 | 0 | 6 | 19 |
| [CWE-307](../../CWE-307/Sectinel.md) | Improper Restriction of Excessive Authentication Attempts | 1 | 1 | 23 | 19 |
| [CWE-308](../../CWE-308/Sectinel.md) | Use of Single-factor Authentication | 0 | 0 | 16 | 2 |
| [CWE-311](../../CWE-311/Sectinel.md) | Missing Encryption of Sensitive Data | 1 | 0 | 4 | 1 |
| [CWE-312](../../CWE-312/Sectinel.md) | Cleartext Storage of Sensitive Information | 2 | 0 | 15 | 5 |
| [CWE-319](../../CWE-319/Sectinel.md) | Cleartext Transmission of Sensitive Information | 0 | 0 | 3 | 3 |
| [CWE-321](../../CWE-321/Sectinel.md) | Use of Hard-coded Cryptographic Key | 0 | 0 | 0 | 1 |
| [CWE-326](../../CWE-326/Sectinel.md) | Inadequate Encryption Strength | 0 | 0 | 1 | 0 |
| [CWE-327](../../CWE-327/Sectinel.md) | Use of a Broken or Risky Cryptographic Algorithm | 0 | 0 | 5 | 11 |
| [CWE-328](../../CWE-328/Sectinel.md) | Use of Weak Hash | 0 | 0 | 2 | 2 |
| [CWE-330](../../CWE-330/Sectinel.md) | Use of Insufficiently Random Values | 0 | 0 | 1 | 0 |
| [CWE-331](../../CWE-331/Sectinel.md) | Insufficient Entropy | 0 | 0 | 0 | 2 |
| [CWE-338](../../CWE-338/Sectinel.md) | Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) | 0 | 0 | 0 | 1 |
| [CWE-345](../../CWE-345/Sectinel.md) | Insufficient Verification of Data Authenticity | 3 | 0 | 2 | 3 |
| [CWE-346](../../CWE-346/Sectinel.md) | Origin Validation Error | 1 | 0 | 0 | 2 |
| [CWE-347](../../CWE-347/Sectinel.md) | Improper Verification of Cryptographic Signature | 4 | 0 | 7 | 4 |
| [CWE-352](../../CWE-352/Sectinel.md) | Cross-Site Request Forgery | 0 | 0 | 10 | 18 |
| [CWE-353](../../CWE-353/Sectinel.md) | Missing Support for Integrity Check | 2 | 1 | 1 | 0 |
| [CWE-359](../../CWE-359/Sectinel.md) | Exposure of Private Personal Information to an Unauthorized Actor | 0 | 1 | 5 | 3 |
| [CWE-362](../../CWE-362/Sectinel.md) | Concurrent Execution using Shared Resource with Improper Synchronization | 0 | 0 | 0 | 9 |
| [CWE-367](../../CWE-367/Sectinel.md) | Time-of-check Time-of-use (TOCTOU) Race Condition | 0 | 0 | 1 | 5 |
| [CWE-384](../../CWE-384/Sectinel.md) | Session Fixation | 0 | 0 | 0 | 5 |
| [CWE-390](../../CWE-390/Sectinel.md) | Detection of Error Condition Without Action | 0 | 0 | 1 | 0 |
| [CWE-400](../../CWE-400/Sectinel.md) | Uncontrolled Resource Consumption | 0 | 0 | 8 | 7 |
| [CWE-404](../../CWE-404/Sectinel.md) | Improper Resource Shutdown or Release | 0 | 0 | 0 | 1 |
| [CWE-416](../../CWE-416/Sectinel.md) | Use After Free | 0 | 0 | 0 | 1 |
| [CWE-425](../../CWE-425/Sectinel.md) | Direct Request | 0 | 0 | 0 | 3 |
| [CWE-426](../../CWE-426/Sectinel.md) | Untrusted Search Path | 0 | 0 | 7 | 4 |
| [CWE-434](../../CWE-434/Sectinel.md) | Unrestricted Upload of File with Dangerous Type | 0 | 0 | 0 | 3 |
| [CWE-441](../../CWE-441/Sectinel.md) | Unintended Proxy or Intermediary | 0 | 0 | 0 | 1 |
| [CWE-444](../../CWE-444/Sectinel.md) | Inconsistent Interpretation of HTTP Requests | 0 | 0 | 0 | 2 |
| [CWE-457](../../CWE-457/Sectinel.md) | Use of Uninitialized Variable | 0 | 0 | 0 | 1 |
| [CWE-502](../../CWE-502/Sectinel.md) | Deserialization of Untrusted Data | 0 | 0 | 7 | 5 |
| [CWE-521](../../CWE-521/Sectinel.md) | Weak Password Requirements | 0 | 0 | 5 | 10 |
| [CWE-522](../../CWE-522/Sectinel.md) | Insufficiently Protected Credentials | 0 | 0 | 25 | 16 |
| [CWE-532](../../CWE-532/Sectinel.md) | Insertion of Sensitive Information into Log File | 0 | 0 | 2 | 1 |
| [CWE-548](../../CWE-548/Sectinel.md) | Exposure of Information Through Directory Listing | 0 | 0 | 0 | 1 |
| [CWE-552](../../CWE-552/Sectinel.md) | Files or Directories Accessible to External Parties | 0 | 0 | 0 | 3 |
| [CWE-598](../../CWE-598/Sectinel.md) | Use of HTTP Request With Sensitive Query String | 0 | 0 | 1 | 8 |
| [CWE-601](../../CWE-601/Sectinel.md) | URL Redirection to Untrusted Site | 0 | 0 | 3 | 7 |
| [CWE-611](../../CWE-611/Sectinel.md) | Improper Restriction of XML External Entity Reference | 0 | 0 | 4 | 8 |
| [CWE-614](../../CWE-614/Sectinel.md) | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | 0 | 0 | 1 | 0 |
| [CWE-639](../../CWE-639/Sectinel.md) | Authorization Bypass Through User-Controlled Key | 0 | 0 | 7 | 19 |
| [CWE-640](../../CWE-640/Sectinel.md) | Weak Password Recovery Mechanism for Forgotten Password | 0 | 0 | 0 | 1 |
| [CWE-643](../../CWE-643/Sectinel.md) | Improper Neutralization of Data within XPath Expressions | 0 | 0 | 0 | 2 |
| [CWE-653](../../CWE-653/Sectinel.md) | Improper Isolation or Compartmentalization | 6 | 0 | 17 | 7 |
| [CWE-668](../../CWE-668/Sectinel.md) | Exposure of Resource to Wrong Sphere | 0 | 0 | 14 | 7 |
| [CWE-732](../../CWE-732/Sectinel.md) | Incorrect Permission Assignment for Critical Resource | 0 | 0 | 16 | 11 |
| [CWE-770](../../CWE-770/Sectinel.md) | Allocation of Resources Without Limits or Throttling | 0 | 0 | 20 | 21 |
| [CWE-776](../../CWE-776/Sectinel.md) | Improper Restriction of Recursive Entity References in DTDs | 0 | 0 | 0 | 3 |
| [CWE-778](../../CWE-778/Sectinel.md) | Insufficient Logging | 0 | 0 | 23 | 6 |
| [CWE-787](../../CWE-787/Sectinel.md) | Out-of-bounds Write | 0 | 0 | 0 | 1 |
| [CWE-798](../../CWE-798/Sectinel.md) | Use of Hard-coded Credentials | 0 | 0 | 14 | 14 |
| [CWE-829](../../CWE-829/Sectinel.md) | Inclusion of Functionality from Untrusted Control Sphere | 1 | 0 | 4 | 3 |
| [CWE-841](../../CWE-841/Sectinel.md) | Improper Enforcement of Behavioral Workflow | 0 | 0 | 0 | 4 |
| [CWE-843](../../CWE-843/Sectinel.md) | Access of Resource Using Incompatible Type | 0 | 0 | 0 | 4 |
| [CWE-862](../../CWE-862/Sectinel.md) | Missing Authorization | 0 | 0 | 1 | 5 |
| [CWE-863](../../CWE-863/Sectinel.md) | Incorrect Authorization | 0 | 0 | 0 | 2 |
| [CWE-915](../../CWE-915/Sectinel.md) | Improperly Controlled Modification of Dynamically-Determined Object Attributes | 0 | 0 | 6 | 11 |
| [CWE-916](../../CWE-916/Sectinel.md) | Use of Password Hash With Insufficient Computational Effort | 0 | 0 | 3 | 1 |
| [CWE-918](../../CWE-918/Sectinel.md) | Server-Side Request Forgery | 0 | 0 | 14 | 19 |
| [CWE-939](../../CWE-939/Sectinel.md) | Improper Authorization in Handler for Custom URL Scheme | 0 | 0 | 0 | 1 |
| [CWE-942](../../CWE-942/Sectinel.md) | Permissive Cross-domain Security Policy with Untrusted Domains | 0 | 0 | 2 | 3 |
| [CWE-943](../../CWE-943/Sectinel.md) | Improper Neutralization of Special Elements in Data Query Logic | 0 | 0 | 3 | 5 |
| [CWE-1004](../../CWE-1004/Sectinel.md) | Sensitive Cookie Without 'HttpOnly' Flag | 0 | 0 | 0 | 1 |
| [CWE-1021](../../CWE-1021/Sectinel.md) | Improper Restriction of Rendered UI Layers or Frames | 0 | 0 | 2 | 2 |
| [CWE-1104](../../CWE-1104/Sectinel.md) | Use of Unmaintained Third Party Components | 0 | 0 | 2 | 0 |
| [CWE-1188](../../CWE-1188/Sectinel.md) | Initialization of a Resource with an Insecure Default | 0 | 0 | 1 | 3 |
| [CWE-1275](../../CWE-1275/Sectinel.md) | Sensitive Cookie with Improper SameSite Attribute | 0 | 0 | 0 | 3 |
| [CWE-1321](../../CWE-1321/Sectinel.md) | Improperly Controlled Modification of Object Prototype Attributes | 0 | 0 | 2 | 2 |
| [CWE-1333](../../CWE-1333/Sectinel.md) | Inefficient Regular Expression Complexity | 0 | 0 | 2 | 0 |
| [CWE-1336](../../CWE-1336/Sectinel.md) | Improper Neutralization of Special Elements Used in a Template Engine | 0 | 0 | 2 | 7 |
| [CWE-1385](../../CWE-1385/Sectinel.md) | Missing Origin Validation in WebSockets | 0 | 0 | 0 | 2 |
| [CWE-1390](../../CWE-1390/Sectinel.md) | Weak Authentication | 0 | 0 | 0 | 1 |
| [CWE-1392](../../CWE-1392/Sectinel.md) | Use of Default Credentials | 0 | 0 | 1 | 12 |
| [CWE-1393](../../CWE-1393/Sectinel.md) | Use of Default Password | 0 | 0 | 1 | 1 |
| [CWE-1395](../../CWE-1395/Sectinel.md) | Dependency on Vulnerable Third-Party Component | 0 | 1 | 8 | 3 |
| [CWE-1427](../../CWE-1427/Sectinel.md) | Improper Neutralization of Input Used for LLM Prompting | 0 | 0 | 4 | 3 |
| [CWE-1465](../../CWE-1465/Sectinel.md) | Improper Session Invalidation after User Logout | 0 | 0 | 0 | 1 |
| [CWE-1472](../../CWE-1472/Sectinel.md) | Generation of Credential with Long Expiration | 0 | 0 | 4 | 4 |
