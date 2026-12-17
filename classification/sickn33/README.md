# Agentic Awesome Skills by CWE

[sickn33 source snapshot](https://github.com/sickn33/agentic-awesome-skills/tree/2819eb0e7273bf8f72f8e6beef4b74c4d23faa8a/skills) · [Classification index](index.json) · [MITRE CWE 5.1](https://cwe.mitre.org/data/downloads.html)

Of 3,829 Markdown files scanned, 536 had evidence for a CWE assignment. The primary classifications include 7 explicit matches and 529 inferred matches. The remaining 3,293 files lacked sufficient evidence for inclusion.

The table covers all 116 CWE IDs, including 30 that appear only as related topics. Each of the 358 published files appears once under its primary CWE. Related topics link to that copy. Another 23 files are byte-for-byte matches and link to the earlier copies. A file can contribute to several rows.

## How to read the classifications

Explicit references to active MITRE weakness IDs take precedence. Inferences use the skill title, filename, headings, guidance, and mentions. Repeated matches receive more weight. The first topic determines the primary folder. Lines are one-based. An empty line value means the filename supplied the evidence. These assignments describe topics and do not establish that vulnerabilities exist.

A reviewed assignment uses a direct description of a weakness or preventive control. Generic instructions, examples unrelated to the skill and repeated access disclaimers were excluded during review. Inferred matches can still include incidental mentions.

The 155 classification-only records retain their CWE assignments without the original documents. Screening held back material that may contain offensive procedures or needs further review. Some benign material may fall into this group. The record ID is the SHA-256 digest of the exact UTF-8 source path, including the skills directory. Tables display its first 16 characters.

## Source and credits

Published copies retain the original file bytes and use the name `SKILL.md` in their own directories. The index provides the snapshot path, upstream project, Git blob ID and SHA-256 digest. Review third-party content before use. The [content license](LICENSE-CONTENT.txt) and [code license](LICENSE.txt) accompany this snapshot. See the [upstream credits](https://github.com/sickn33/agentic-awesome-skills/blob/2819eb0e7273bf8f72f8e6beef4b74c4d23faa8a/docs/sources/sources.md) for third-party terms. Skill-specific notices are retained with new copies.

| Upstream project | Published files |
| --- | ---: |
| [sickn33/agentic-awesome-skills](https://github.com/sickn33/agentic-awesome-skills) | 358 |

## Browse by CWE

| CWE | Topic | Primary files | Related files | Existing files | Classification only |
| --- | --- | ---: | ---: | ---: | ---: |
| [CWE-20](../../CWE-20%20Improper%20Input%20Validation/sickn33.md) | Improper Input Validation | 18 | 15 | 5 | 7 |
| [CWE-22](../../CWE-22%20Path%20Traversal/sickn33.md) | Improper Limitation of a Pathname to a Restricted Directory | 9 | 5 | 2 | 24 |
| [CWE-59](../../CWE-59%20Link%20Following/sickn33.md) | Improper Link Resolution Before File Access | 0 | 0 | 0 | 1 |
| [CWE-73](../../CWE-73%20External%20Control%20of%20File%20Paths/sickn33.md) | External Control of File Name or Path | 0 | 1 | 0 | 0 |
| [CWE-77](../../CWE-77%20Command%20Injection/sickn33.md) | Improper Neutralization of Special Elements used in a Command | 1 | 5 | 2 | 18 |
| [CWE-78](../../CWE-78%20OS%20Command%20Injection/sickn33.md) | Improper Neutralization of Special Elements used in an OS Command | 1 | 1 | 0 | 1 |
| [CWE-79](../../CWE-79%20XSS/sickn33.md) | Improper Neutralization of Input During Web Page Generation | 4 | 19 | 4 | 53 |
| [CWE-88](../../CWE-88%20Argument%20Injection/sickn33.md) | Improper Neutralization of Argument Delimiters in a Command | 0 | 0 | 0 | 1 |
| [CWE-89](../../CWE-89%20SQL%20Injection/sickn33.md) | Improper Neutralization of Special Elements used in an SQL Command | 16 | 23 | 7 | 37 |
| [CWE-90](../../CWE-90%20LDAP%20Injection/sickn33.md) | Improper Neutralization of Special Elements used in an LDAP Query | 0 | 0 | 1 | 2 |
| [CWE-93](../../CWE-93%20CRLF%20Injection/sickn33.md) | Improper Neutralization of CRLF Sequences | 0 | 0 | 0 | 1 |
| [CWE-94](../../CWE-94%20Code%20Injection/sickn33.md) | Improper Control of Generation of Code | 0 | 0 | 0 | 5 |
| [CWE-95](../../CWE-95%20Eval%20Injection/sickn33.md) | Improper Neutralization of Directives in Dynamically Evaluated Code | 1 | 0 | 0 | 1 |
| [CWE-98](../../CWE-98%20PHP%20File%20Inclusion/sickn33.md) | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | 0 | 0 | 10 |
| [CWE-116](../../CWE-116%20Improper%20Output%20Encoding/sickn33.md) | Improper Encoding or Escaping of Output | 1 | 1 | 2 | 4 |
| [CWE-117](../../CWE-117%20Log%20Injection/sickn33.md) | Improper Output Neutralization for Logs | 0 | 1 | 1 | 0 |
| [CWE-119](../../CWE-119%20Buffer%20Bounds%20Errors/sickn33.md) | Improper Restriction of Operations within the Bounds of a Memory Buffer | 1 | 2 | 0 | 2 |
| [CWE-121](../../CWE-121%20Stack%20Buffer%20Overflow/sickn33.md) | Stack-based Buffer Overflow | 2 | 0 | 0 | 2 |
| [CWE-122](../../CWE-122%20Heap%20Buffer%20Overflow/sickn33.md) | Heap-based Buffer Overflow | 0 | 0 | 0 | 5 |
| [CWE-125](../../CWE-125%20Out-of-Bounds%20Read/sickn33.md) | Out-of-bounds Read | 0 | 0 | 0 | 2 |
| [CWE-190](../../CWE-190%20Integer%20Overflow/sickn33.md) | Integer Overflow or Wraparound | 2 | 1 | 0 | 3 |
| [CWE-200](../../CWE-200%20Sensitive%20Information%20Exposure/sickn33.md) | Exposure of Sensitive Information to an Unauthorized Actor | 6 | 11 | 4 | 28 |
| [CWE-208](../../CWE-208%20Timing%20Side%20Channel/sickn33.md) | Observable Timing Discrepancy | 1 | 6 | 1 | 3 |
| [CWE-209](../../CWE-209%20Sensitive%20Data%20in%20Error%20Messages/sickn33.md) | Generation of Error Message Containing Sensitive Information | 1 | 0 | 1 | 6 |
| [CWE-212](../../CWE-212%20Incomplete%20Sensitive%20Data%20Removal/sickn33.md) | Improper Removal of Sensitive Information Before Storage or Transfer | 4 | 1 | 0 | 0 |
| [CWE-214](../../CWE-214%20Visible%20Sensitive%20Process%20Arguments/sickn33.md) | Invocation of Process Using Visible Sensitive Information | 1 | 0 | 0 | 0 |
| [CWE-250](../../CWE-250%20Unnecessary%20Privileges/sickn33.md) | Execution with Unnecessary Privileges | 3 | 3 | 0 | 0 |
| [CWE-259](../../CWE-259%20Hardcoded%20Password/sickn33.md) | Use of Hard-coded Password | 0 | 3 | 0 | 1 |
| [CWE-269](../../CWE-269%20Improper%20Privilege%20Management/sickn33.md) | Improper Privilege Management | 21 | 14 | 6 | 41 |
| [CWE-284](../../CWE-284%20Improper%20Access%20Control/sickn33.md) | Improper Access Control | 3 | 8 | 0 | 6 |
| [CWE-285](../../CWE-285%20Improper%20Authorization/sickn33.md) | Improper Authorization | 2 | 3 | 0 | 6 |
| [CWE-287](../../CWE-287%20Improper%20Authentication/sickn33.md) | Improper Authentication | 0 | 5 | 0 | 57 |
| [CWE-294](../../CWE-294%20Replay%20Authentication%20Bypass/sickn33.md) | Authentication Bypass by Capture-replay | 6 | 3 | 0 | 9 |
| [CWE-295](../../CWE-295%20Improper%20Certificate%20Validation/sickn33.md) | Improper Certificate Validation | 1 | 0 | 0 | 2 |
| [CWE-296](../../CWE-296%20Certificate%20Chain%20Validation/sickn33.md) | Improper Following of a Certificate's Chain of Trust | 0 | 1 | 0 | 0 |
| [CWE-298](../../CWE-298%20Certificate%20Expiration%20Check/sickn33.md) | Improper Validation of Certificate Expiration | 1 | 0 | 0 | 0 |
| [CWE-306](../../CWE-306%20Missing%20Authentication/sickn33.md) | Missing Authentication for Critical Functionality | 2 | 2 | 0 | 13 |
| [CWE-307](../../CWE-307%20Excessive%20Authentication%20Attempts/sickn33.md) | Improper Restriction of Excessive Authentication Attempts | 2 | 2 | 1 | 18 |
| [CWE-308](../../CWE-308%20Single-Factor%20Authentication/sickn33.md) | Use of Single-factor Authentication | 2 | 2 | 2 | 3 |
| [CWE-311](../../CWE-311%20Missing%20Encryption/sickn33.md) | Missing Encryption of Sensitive Data | 1 | 0 | 0 | 0 |
| [CWE-312](../../CWE-312%20Cleartext%20Storage/sickn33.md) | Cleartext Storage of Sensitive Information | 11 | 6 | 1 | 1 |
| [CWE-319](../../CWE-319%20Cleartext%20Transmission/sickn33.md) | Cleartext Transmission of Sensitive Information | 1 | 0 | 0 | 0 |
| [CWE-321](../../CWE-321%20Hardcoded%20Cryptographic%20Key/sickn33.md) | Use of Hard-coded Cryptographic Key | 1 | 0 | 0 | 0 |
| [CWE-327](../../CWE-327%20Weak%20Cryptographic%20Algorithm/sickn33.md) | Use of a Broken or Risky Cryptographic Algorithm | 1 | 0 | 1 | 4 |
| [CWE-330](../../CWE-330%20Insufficient%20Randomness/sickn33.md) | Use of Insufficiently Random Values | 0 | 1 | 0 | 3 |
| [CWE-345](../../CWE-345%20Insufficient%20Data%20Authenticity%20Checks/sickn33.md) | Insufficient Verification of Data Authenticity | 1 | 0 | 1 | 1 |
| [CWE-346](../../CWE-346%20Origin%20Validation%20Error/sickn33.md) | Origin Validation Error | 0 | 0 | 0 | 1 |
| [CWE-347](../../CWE-347%20Improper%20Signature%20Verification/sickn33.md) | Improper Verification of Cryptographic Signature | 12 | 3 | 3 | 5 |
| [CWE-352](../../CWE-352%20CSRF/sickn33.md) | Cross-Site Request Forgery | 6 | 12 | 5 | 29 |
| [CWE-359](../../CWE-359%20Private%20Information%20Exposure/sickn33.md) | Exposure of Private Personal Information to an Unauthorized Actor | 3 | 2 | 1 | 6 |
| [CWE-362](../../CWE-362%20Race%20Condition/sickn33.md) | Concurrent Execution using Shared Resource with Improper Synchronization | 6 | 8 | 2 | 20 |
| [CWE-367](../../CWE-367%20TOCTOU%20Race%20Condition/sickn33.md) | Time-of-check Time-of-use (TOCTOU) Race Condition | 0 | 1 | 0 | 8 |
| [CWE-384](../../CWE-384%20Session%20Fixation/sickn33.md) | Session Fixation | 1 | 2 | 1 | 11 |
| [CWE-390](../../CWE-390%20Ignored%20Error/sickn33.md) | Detection of Error Condition Without Action | 6 | 4 | 1 | 0 |
| [CWE-400](../../CWE-400%20Resource%20Exhaustion/sickn33.md) | Uncontrolled Resource Consumption | 2 | 5 | 1 | 8 |
| [CWE-401](../../CWE-401%20Memory%20Leak/sickn33.md) | Missing Release of Memory after Effective Lifetime | 8 | 7 | 2 | 0 |
| [CWE-404](../../CWE-404%20Improper%20Resource%20Release/sickn33.md) | Improper Resource Shutdown or Release | 2 | 0 | 0 | 0 |
| [CWE-415](../../CWE-415%20Double%20Free/sickn33.md) | Double Free | 0 | 0 | 0 | 2 |
| [CWE-416](../../CWE-416%20Use%20After%20Free/sickn33.md) | Use After Free | 1 | 0 | 0 | 5 |
| [CWE-426](../../CWE-426%20Untrusted%20Search%20Path/sickn33.md) | Untrusted Search Path | 0 | 0 | 0 | 1 |
| [CWE-434](../../CWE-434%20Unrestricted%20File%20Upload/sickn33.md) | Unrestricted Upload of File with Dangerous Type | 0 | 1 | 1 | 3 |
| [CWE-441](../../CWE-441%20Unintended%20Proxy/sickn33.md) | Unintended Proxy or Intermediary | 0 | 0 | 0 | 1 |
| [CWE-444](../../CWE-444%20HTTP%20Request%20Smuggling/sickn33.md) | Inconsistent Interpretation of HTTP Requests | 0 | 0 | 0 | 6 |
| [CWE-476](../../CWE-476%20NULL%20Pointer%20Dereference/sickn33.md) | NULL Pointer Dereference | 1 | 2 | 0 | 0 |
| [CWE-494](../../CWE-494%20Download%20Without%20Integrity%20Check/sickn33.md) | Download of Code Without Integrity Check | 0 | 2 | 0 | 1 |
| [CWE-502](../../CWE-502%20Insecure%20Deserialization/sickn33.md) | Deserialization of Untrusted Data | 1 | 4 | 0 | 8 |
| [CWE-506](../../CWE-506%20Embedded%20Malicious%20Code/sickn33.md) | Embedded Malicious Code | 1 | 0 | 0 | 0 |
| [CWE-521](../../CWE-521%20Weak%20Password%20Requirements/sickn33.md) | Weak Password Requirements | 2 | 0 | 0 | 7 |
| [CWE-522](../../CWE-522%20Insufficient%20Credential%20Protection/sickn33.md) | Insufficiently Protected Credentials | 42 | 22 | 4 | 9 |
| [CWE-523](../../CWE-523%20Unprotected%20Credential%20Transport/sickn33.md) | Unprotected Transport of Credentials | 0 | 0 | 0 | 1 |
| [CWE-532](../../CWE-532%20Sensitive%20Data%20in%20Logs/sickn33.md) | Insertion of Sensitive Information into Log File | 12 | 13 | 2 | 1 |
| [CWE-540](../../CWE-540%20Sensitive%20Data%20in%20Source%20Code/sickn33.md) | Inclusion of Sensitive Information in Source Code | 0 | 0 | 0 | 1 |
| [CWE-552](../../CWE-552%20Externally%20Accessible%20Files/sickn33.md) | Files or Directories Accessible to External Parties | 0 | 0 | 0 | 2 |
| [CWE-561](../../CWE-561%20Dead%20Code/sickn33.md) | Dead Code | 2 | 4 | 1 | 0 |
| [CWE-598](../../CWE-598%20Sensitive%20Data%20in%20Query%20Strings/sickn33.md) | Use of HTTP Request With Sensitive Query String | 1 | 0 | 0 | 4 |
| [CWE-601](../../CWE-601%20Open%20Redirect/sickn33.md) | URL Redirection to Untrusted Site | 4 | 1 | 1 | 10 |
| [CWE-611](../../CWE-611%20XXE/sickn33.md) | Improper Restriction of XML External Entity Reference | 1 | 1 | 1 | 15 |
| [CWE-639](../../CWE-639%20IDOR/sickn33.md) | Authorization Bypass Through User-Controlled Key | 1 | 4 | 3 | 45 |
| [CWE-640](../../CWE-640%20Weak%20Password%20Recovery/sickn33.md) | Weak Password Recovery Mechanism for Forgotten Password | 0 | 0 | 0 | 3 |
| [CWE-643](../../CWE-643%20XPath%20Injection/sickn33.md) | Improper Neutralization of Data within XPath Expressions | 0 | 0 | 0 | 1 |
| [CWE-653](../../CWE-653%20Improper%20Isolation/sickn33.md) | Improper Isolation or Compartmentalization | 9 | 5 | 0 | 13 |
| [CWE-668](../../CWE-668%20Exposure%20to%20the%20Wrong%20Sphere/sickn33.md) | Exposure of Resource to Wrong Sphere | 1 | 4 | 0 | 5 |
| [CWE-674](../../CWE-674%20Uncontrolled%20Recursion/sickn33.md) | Uncontrolled Recursion | 2 | 0 | 0 | 0 |
| [CWE-732](../../CWE-732%20Incorrect%20Resource%20Permissions/sickn33.md) | Incorrect Permission Assignment for Critical Resource | 5 | 1 | 0 | 2 |
| [CWE-770](../../CWE-770%20Missing%20Resource%20Limits/sickn33.md) | Allocation of Resources Without Limits or Throttling | 24 | 19 | 6 | 25 |
| [CWE-776](../../CWE-776%20XML%20Entity%20Expansion/sickn33.md) | Improper Restriction of Recursive Entity References in DTDs | 0 | 0 | 0 | 1 |
| [CWE-778](../../CWE-778%20Insufficient%20Logging/sickn33.md) | Insufficient Logging | 8 | 5 | 1 | 0 |
| [CWE-787](../../CWE-787%20Out-of-Bounds%20Write/sickn33.md) | Out-of-bounds Write | 0 | 0 | 0 | 3 |
| [CWE-798](../../CWE-798%20Hardcoded%20Credentials/sickn33.md) | Use of Hard-coded Credentials | 24 | 18 | 0 | 10 |
| [CWE-829](../../CWE-829%20Untrusted%20Functionality%20Inclusion/sickn33.md) | Inclusion of Functionality from Untrusted Control Sphere | 2 | 1 | 1 | 5 |
| [CWE-835](../../CWE-835%20Infinite%20Loop/sickn33.md) | Loop with Unreachable Exit Condition | 4 | 0 | 0 | 0 |
| [CWE-841](../../CWE-841%20Improper%20Workflow%20Enforcement/sickn33.md) | Improper Enforcement of Behavioral Workflow | 0 | 0 | 0 | 2 |
| [CWE-843](../../CWE-843%20Type%20Confusion/sickn33.md) | Access of Resource Using Incompatible Type | 0 | 0 | 1 | 1 |
| [CWE-862](../../CWE-862%20Missing%20Authorization/sickn33.md) | Missing Authorization | 0 | 1 | 1 | 6 |
| [CWE-915](../../CWE-915%20Mass%20Assignment/sickn33.md) | Improperly Controlled Modification of Dynamically-Determined Object Attributes | 1 | 1 | 1 | 16 |
| [CWE-916](../../CWE-916%20Weak%20Password%20Hashing/sickn33.md) | Use of Password Hash With Insufficient Computational Effort | 2 | 4 | 0 | 2 |
| [CWE-918](../../CWE-918%20SSRF/sickn33.md) | Server-Side Request Forgery | 2 | 3 | 4 | 45 |
| [CWE-942](../../CWE-942%20Permissive%20Cross-Domain%20Policy/sickn33.md) | Permissive Cross-domain Security Policy with Untrusted Domains | 1 | 1 | 0 | 6 |
| [CWE-943](../../CWE-943%20Data%20Query%20Injection/sickn33.md) | Improper Neutralization of Special Elements in Data Query Logic | 0 | 1 | 1 | 9 |
| [CWE-1004](../../CWE-1004%20Missing%20HttpOnly%20Cookie%20Flag/sickn33.md) | Sensitive Cookie Without 'HttpOnly' Flag | 0 | 0 | 0 | 1 |
| [CWE-1021](../../CWE-1021%20Clickjacking/sickn33.md) | Improper Restriction of Rendered UI Layers or Frames | 1 | 2 | 1 | 4 |
| [CWE-1104](../../CWE-1104%20Unmaintained%20Third-Party%20Components/sickn33.md) | Use of Unmaintained Third Party Components | 1 | 0 | 0 | 0 |
| [CWE-1188](../../CWE-1188%20Insecure%20Defaults/sickn33.md) | Initialization of a Resource with an Insecure Default | 0 | 2 | 1 | 0 |
| [CWE-1236](../../CWE-1236%20CSV%20Formula%20Injection/sickn33.md) | Improper Neutralization of Formula Elements in a CSV File | 3 | 0 | 0 | 1 |
| [CWE-1275](../../CWE-1275%20Improper%20SameSite%20Cookie%20Attribute/sickn33.md) | Sensitive Cookie with Improper SameSite Attribute | 0 | 1 | 0 | 3 |
| [CWE-1321](../../CWE-1321%20Prototype%20Pollution/sickn33.md) | Improperly Controlled Modification of Object Prototype Attributes | 0 | 0 | 0 | 3 |
| [CWE-1333](../../CWE-1333%20ReDoS/sickn33.md) | Inefficient Regular Expression Complexity | 0 | 0 | 1 | 5 |
| [CWE-1336](../../CWE-1336%20Template%20Injection/sickn33.md) | Improper Neutralization of Special Elements Used in a Template Engine | 0 | 1 | 1 | 12 |
| [CWE-1385](../../CWE-1385%20Missing%20WebSocket%20Origin%20Validation/sickn33.md) | Missing Origin Validation in WebSockets | 0 | 0 | 0 | 1 |
| [CWE-1392](../../CWE-1392%20Default%20Credentials/sickn33.md) | Use of Default Credentials | 0 | 0 | 0 | 9 |
| [CWE-1393](../../CWE-1393%20Default%20Password/sickn33.md) | Use of Default Password | 0 | 1 | 0 | 5 |
| [CWE-1395](../../CWE-1395%20Vulnerable%20Third-Party%20Component/sickn33.md) | Dependency on Vulnerable Third-Party Component | 9 | 8 | 2 | 0 |
| [CWE-1426](../../CWE-1426%20Improper%20AI%20Output%20Validation/sickn33.md) | Improper Validation of Generative AI Output | 0 | 3 | 0 | 1 |
| [CWE-1427](../../CWE-1427%20Prompt%20Injection/sickn33.md) | Improper Neutralization of Input Used for LLM Prompting | 16 | 7 | 2 | 13 |
| [CWE-1463](../../CWE-1463%20Insufficient%20Session%20Timeout/sickn33.md) | Insufficient Session Timeout Value | 0 | 0 | 0 | 1 |
| [CWE-1472](../../CWE-1472%20Long-Lived%20Credential/sickn33.md) | Generation of Credential with Long Expiration | 0 | 0 | 0 | 2 |
