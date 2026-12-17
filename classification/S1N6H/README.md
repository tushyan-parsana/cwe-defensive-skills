# Bug Bounty Skills by CWE

[S1N6H source snapshot](https://github.com/S1N6H/Bug-Bounty-Skills/tree/73c0962ed4d8fd65e1dee0757e02709e38a3eac8/skills) · [Classification index](index.json) · [MITRE CWE 5.1](https://cwe.mitre.org/data/downloads.html)

Of 3,149 Markdown files scanned, 1,087 had evidence for a CWE assignment. The primary classifications include 42 explicit matches and 1,045 inferred matches. The remaining 2,062 files had no clear match and are excluded.

The table covers all 141 CWE IDs, including 50 that appear only as related topics. Each of the 381 published files appears once under its primary CWE. Related topics link to that copy. A file can contribute to several rows.

## How to read the classifications

Explicit references to active MITRE weakness IDs take precedence. Inferences use the skill title, filename, headings, guidance, and mentions. Repeated matches receive more weight. The first topic determines the primary folder. Lines are one-based. An empty line value means the filename supplied the evidence. These assignments describe topics and do not establish that vulnerabilities exist.

References to CWE-16, CWE-255, CWE-937 and CWE-1035 were retained as other references because the catalog did not list them as current weaknesses.

The 706 classification-only records retain their CWE assignments without the original documents. Screening held back material that may contain offensive procedures or needs further review. Some benign material may fall into this group. The record ID is the SHA-256 digest of the exact UTF-8 source path, including the skills directory. Tables display its first 16 characters.

## Source and credits

The source snapshot flattens the original skill filenames. Published copies retain the original file bytes and use the name `SKILL.md` in their own directories. The index provides the snapshot path, upstream project, Git blob ID and SHA-256 digest. Review third-party content before use. The [source license](LICENSE.txt) accompanies the snapshot. Check the corresponding upstream project for additional terms.

| Upstream project | Published files |
| --- | ---: |
| [alirezarezvani/claude-skills](https://github.com/alirezarezvani/claude-skills) | 43 |
| [anthropics/skills](https://github.com/anthropics/skills) | 1 |
| [davepoon/buildwithclaude](https://github.com/davepoon/buildwithclaude) | 28 |
| [Jeffallan/claude-skills](https://github.com/Jeffallan/claude-skills) | 49 |
| [kyssta-exe/skills](https://github.com/kyssta-exe/skills) | 252 |
| [mrgoonie/claudekit-skills](https://github.com/mrgoonie/claudekit-skills) | 8 |

## Browse by CWE

| CWE | Topic | Primary files | Related files | Classification only |
| --- | --- | ---: | ---: | ---: |
| [CWE-20](../../CWE-20%20Improper%20Input%20Validation/S1N6H.md) | Improper Input Validation | 17 | 14 | 79 |
| [CWE-22](../../CWE-22%20Path%20Traversal/S1N6H.md) | Improper Limitation of a Pathname to a Restricted Directory | 3 | 9 | 137 |
| [CWE-23](../../CWE-23%20Relative%20Path%20Traversal/S1N6H.md) | Relative Path Traversal | 0 | 0 | 1 |
| [CWE-24](../../CWE-24%20Dot-Dot%20Slash%20Path%20Traversal/S1N6H.md) | Path Traversal: '../filedir' | 0 | 0 | 1 |
| [CWE-59](../../CWE-59%20Link%20Following/S1N6H.md) | Improper Link Resolution Before File Access | 0 | 0 | 2 |
| [CWE-74](../../CWE-74%20Injection/S1N6H.md) | Improper Neutralization of Special Elements in Output Used by a Downstream Component | 0 | 0 | 2 |
| [CWE-77](../../CWE-77%20Command%20Injection/S1N6H.md) | Improper Neutralization of Special Elements used in a Command | 6 | 8 | 56 |
| [CWE-78](../../CWE-78%20OS%20Command%20Injection/S1N6H.md) | Improper Neutralization of Special Elements used in an OS Command | 1 | 3 | 16 |
| [CWE-79](../../CWE-79%20XSS/S1N6H.md) | Improper Neutralization of Input During Web Page Generation | 5 | 34 | 229 |
| [CWE-88](../../CWE-88%20Argument%20Injection/S1N6H.md) | Improper Neutralization of Argument Delimiters in a Command | 0 | 0 | 8 |
| [CWE-89](../../CWE-89%20SQL%20Injection/S1N6H.md) | Improper Neutralization of Special Elements used in an SQL Command | 29 | 30 | 170 |
| [CWE-90](../../CWE-90%20LDAP%20Injection/S1N6H.md) | Improper Neutralization of Special Elements used in an LDAP Query | 1 | 0 | 5 |
| [CWE-91](../../CWE-91%20XML%20Injection/S1N6H.md) | XML Injection | 0 | 0 | 8 |
| [CWE-93](../../CWE-93%20CRLF%20Injection/S1N6H.md) | Improper Neutralization of CRLF Sequences | 0 | 0 | 18 |
| [CWE-94](../../CWE-94%20Code%20Injection/S1N6H.md) | Improper Control of Generation of Code | 4 | 4 | 21 |
| [CWE-95](../../CWE-95%20Eval%20Injection/S1N6H.md) | Improper Neutralization of Directives in Dynamically Evaluated Code | 0 | 1 | 10 |
| [CWE-98](../../CWE-98%20PHP%20File%20Inclusion/S1N6H.md) | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | 2 | 25 |
| [CWE-113](../../CWE-113%20HTTP%20Header%20CRLF%20Injection/S1N6H.md) | Improper Neutralization of CRLF Sequences in HTTP Headers | 0 | 0 | 3 |
| [CWE-116](../../CWE-116%20Improper%20Output%20Encoding/S1N6H.md) | Improper Encoding or Escaping of Output | 0 | 2 | 6 |
| [CWE-117](../../CWE-117%20Log%20Injection/S1N6H.md) | Improper Output Neutralization for Logs | 0 | 0 | 8 |
| [CWE-119](../../CWE-119%20Buffer%20Bounds%20Errors/S1N6H.md) | Improper Restriction of Operations within the Bounds of a Memory Buffer | 1 | 6 | 20 |
| [CWE-121](../../CWE-121%20Stack%20Buffer%20Overflow/S1N6H.md) | Stack-based Buffer Overflow | 0 | 1 | 12 |
| [CWE-122](../../CWE-122%20Heap%20Buffer%20Overflow/S1N6H.md) | Heap-based Buffer Overflow | 0 | 1 | 15 |
| [CWE-125](../../CWE-125%20Out-of-Bounds%20Read/S1N6H.md) | Out-of-bounds Read | 0 | 0 | 5 |
| [CWE-126](../../CWE-126%20Buffer%20Over-Read/S1N6H.md) | Buffer Over-read | 0 | 0 | 1 |
| [CWE-134](../../CWE-134%20Uncontrolled%20Format%20String/S1N6H.md) | Use of Externally-Controlled Format String | 0 | 0 | 6 |
| [CWE-190](../../CWE-190%20Integer%20Overflow/S1N6H.md) | Integer Overflow or Wraparound | 0 | 1 | 21 |
| [CWE-191](../../CWE-191%20Integer%20Underflow/S1N6H.md) | Integer Underflow (Wrap or Wraparound) | 0 | 0 | 5 |
| [CWE-195](../../CWE-195%20Signed%20to%20Unsigned%20Conversion/S1N6H.md) | Signed to Unsigned Conversion Error | 0 | 0 | 1 |
| [CWE-200](../../CWE-200%20Sensitive%20Information%20Exposure/S1N6H.md) | Exposure of Sensitive Information to an Unauthorized Actor | 10 | 18 | 114 |
| [CWE-208](../../CWE-208%20Timing%20Side%20Channel/S1N6H.md) | Observable Timing Discrepancy | 0 | 4 | 94 |
| [CWE-209](../../CWE-209%20Sensitive%20Data%20in%20Error%20Messages/S1N6H.md) | Generation of Error Message Containing Sensitive Information | 0 | 1 | 21 |
| [CWE-212](../../CWE-212%20Incomplete%20Sensitive%20Data%20Removal/S1N6H.md) | Improper Removal of Sensitive Information Before Storage or Transfer | 0 | 2 | 0 |
| [CWE-223](../../CWE-223%20Missing%20Security%20Information/S1N6H.md) | Omission of Security-relevant Information | 0 | 0 | 1 |
| [CWE-250](../../CWE-250%20Unnecessary%20Privileges/S1N6H.md) | Execution with Unnecessary Privileges | 6 | 2 | 3 |
| [CWE-256](../../CWE-256%20Plaintext%20Password%20Storage/S1N6H.md) | Plaintext Storage of a Password | 0 | 7 | 3 |
| [CWE-259](../../CWE-259%20Hardcoded%20Password/S1N6H.md) | Use of Hard-coded Password | 1 | 1 | 5 |
| [CWE-269](../../CWE-269%20Improper%20Privilege%20Management/S1N6H.md) | Improper Privilege Management | 53 | 29 | 251 |
| [CWE-276](../../CWE-276%20Incorrect%20Default%20Permissions/S1N6H.md) | Incorrect Default Permissions | 0 | 1 | 0 |
| [CWE-284](../../CWE-284%20Improper%20Access%20Control/S1N6H.md) | Improper Access Control | 6 | 4 | 33 |
| [CWE-285](../../CWE-285%20Improper%20Authorization/S1N6H.md) | Improper Authorization | 1 | 2 | 47 |
| [CWE-287](../../CWE-287%20Improper%20Authentication/S1N6H.md) | Improper Authentication | 4 | 8 | 195 |
| [CWE-294](../../CWE-294%20Replay%20Authentication%20Bypass/S1N6H.md) | Authentication Bypass by Capture-replay | 16 | 10 | 64 |
| [CWE-295](../../CWE-295%20Improper%20Certificate%20Validation/S1N6H.md) | Improper Certificate Validation | 0 | 0 | 6 |
| [CWE-299](../../CWE-299%20Certificate%20Revocation%20Check/S1N6H.md) | Improper Check for Certificate Revocation | 1 | 1 | 0 |
| [CWE-306](../../CWE-306%20Missing%20Authentication/S1N6H.md) | Missing Authentication for Critical Functionality | 0 | 5 | 52 |
| [CWE-307](../../CWE-307%20Excessive%20Authentication%20Attempts/S1N6H.md) | Improper Restriction of Excessive Authentication Attempts | 13 | 13 | 88 |
| [CWE-308](../../CWE-308%20Single-Factor%20Authentication/S1N6H.md) | Use of Single-factor Authentication | 13 | 6 | 11 |
| [CWE-311](../../CWE-311%20Missing%20Encryption/S1N6H.md) | Missing Encryption of Sensitive Data | 2 | 2 | 2 |
| [CWE-312](../../CWE-312%20Cleartext%20Storage/S1N6H.md) | Cleartext Storage of Sensitive Information | 8 | 7 | 11 |
| [CWE-319](../../CWE-319%20Cleartext%20Transmission/S1N6H.md) | Cleartext Transmission of Sensitive Information | 3 | 1 | 6 |
| [CWE-321](../../CWE-321%20Hardcoded%20Cryptographic%20Key/S1N6H.md) | Use of Hard-coded Cryptographic Key | 0 | 1 | 2 |
| [CWE-326](../../CWE-326%20Inadequate%20Encryption%20Strength/S1N6H.md) | Inadequate Encryption Strength | 0 | 1 | 1 |
| [CWE-327](../../CWE-327%20Weak%20Cryptographic%20Algorithm/S1N6H.md) | Use of a Broken or Risky Cryptographic Algorithm | 3 | 4 | 33 |
| [CWE-328](../../CWE-328%20Weak%20Hash/S1N6H.md) | Use of Weak Hash | 0 | 2 | 2 |
| [CWE-330](../../CWE-330%20Insufficient%20Randomness/S1N6H.md) | Use of Insufficiently Random Values | 0 | 1 | 4 |
| [CWE-338](../../CWE-338%20Weak%20PRNG/S1N6H.md) | Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) | 0 | 0 | 2 |
| [CWE-345](../../CWE-345%20Insufficient%20Data%20Authenticity%20Checks/S1N6H.md) | Insufficient Verification of Data Authenticity | 2 | 1 | 9 |
| [CWE-346](../../CWE-346%20Origin%20Validation%20Error/S1N6H.md) | Origin Validation Error | 0 | 0 | 10 |
| [CWE-347](../../CWE-347%20Improper%20Signature%20Verification/S1N6H.md) | Improper Verification of Cryptographic Signature | 8 | 1 | 22 |
| [CWE-350](../../CWE-350%20Trust%20in%20Reverse%20DNS/S1N6H.md) | Reliance on Reverse DNS Resolution for a Security-Critical Action | 0 | 0 | 1 |
| [CWE-352](../../CWE-352%20CSRF/S1N6H.md) | Cross-Site Request Forgery | 8 | 12 | 113 |
| [CWE-353](../../CWE-353%20Missing%20Integrity%20Check/S1N6H.md) | Missing Support for Integrity Check | 0 | 0 | 2 |
| [CWE-359](../../CWE-359%20Private%20Information%20Exposure/S1N6H.md) | Exposure of Private Personal Information to an Unauthorized Actor | 2 | 3 | 21 |
| [CWE-362](../../CWE-362%20Race%20Condition/S1N6H.md) | Concurrent Execution using Shared Resource with Improper Synchronization | 2 | 3 | 134 |
| [CWE-367](../../CWE-367%20TOCTOU%20Race%20Condition/S1N6H.md) | Time-of-check Time-of-use (TOCTOU) Race Condition | 0 | 0 | 30 |
| [CWE-369](../../CWE-369%20Divide%20by%20Zero/S1N6H.md) | Divide By Zero | 1 | 0 | 11 |
| [CWE-384](../../CWE-384%20Session%20Fixation/S1N6H.md) | Session Fixation | 0 | 2 | 32 |
| [CWE-390](../../CWE-390%20Ignored%20Error/S1N6H.md) | Detection of Error Condition Without Action | 0 | 3 | 0 |
| [CWE-400](../../CWE-400%20Resource%20Exhaustion/S1N6H.md) | Uncontrolled Resource Consumption | 1 | 6 | 26 |
| [CWE-401](../../CWE-401%20Memory%20Leak/S1N6H.md) | Missing Release of Memory after Effective Lifetime | 4 | 1 | 2 |
| [CWE-404](../../CWE-404%20Improper%20Resource%20Release/S1N6H.md) | Improper Resource Shutdown or Release | 0 | 0 | 1 |
| [CWE-415](../../CWE-415%20Double%20Free/S1N6H.md) | Double Free | 0 | 0 | 4 |
| [CWE-416](../../CWE-416%20Use%20After%20Free/S1N6H.md) | Use After Free | 0 | 0 | 12 |
| [CWE-425](../../CWE-425%20Forced%20Browsing/S1N6H.md) | Direct Request | 0 | 0 | 4 |
| [CWE-426](../../CWE-426%20Untrusted%20Search%20Path/S1N6H.md) | Untrusted Search Path | 5 | 2 | 18 |
| [CWE-434](../../CWE-434%20Unrestricted%20File%20Upload/S1N6H.md) | Unrestricted Upload of File with Dangerous Type | 0 | 2 | 21 |
| [CWE-441](../../CWE-441%20Unintended%20Proxy/S1N6H.md) | Unintended Proxy or Intermediary | 0 | 0 | 3 |
| [CWE-444](../../CWE-444%20HTTP%20Request%20Smuggling/S1N6H.md) | Inconsistent Interpretation of HTTP Requests | 0 | 0 | 43 |
| [CWE-457](../../CWE-457%20Uninitialized%20Variable%20Use/S1N6H.md) | Use of Uninitialized Variable | 0 | 0 | 6 |
| [CWE-476](../../CWE-476%20NULL%20Pointer%20Dereference/S1N6H.md) | NULL Pointer Dereference | 0 | 1 | 4 |
| [CWE-494](../../CWE-494%20Download%20Without%20Integrity%20Check/S1N6H.md) | Download of Code Without Integrity Check | 0 | 0 | 2 |
| [CWE-501](../../CWE-501%20Trust%20Boundary%20Violation/S1N6H.md) | Trust Boundary Violation | 0 | 0 | 1 |
| [CWE-502](../../CWE-502%20Insecure%20Deserialization/S1N6H.md) | Deserialization of Untrusted Data | 2 | 9 | 34 |
| [CWE-506](../../CWE-506%20Embedded%20Malicious%20Code/S1N6H.md) | Embedded Malicious Code | 1 | 0 | 0 |
| [CWE-521](../../CWE-521%20Weak%20Password%20Requirements/S1N6H.md) | Weak Password Requirements | 3 | 3 | 16 |
| [CWE-522](../../CWE-522%20Insufficient%20Credential%20Protection/S1N6H.md) | Insufficiently Protected Credentials | 17 | 17 | 46 |
| [CWE-532](../../CWE-532%20Sensitive%20Data%20in%20Logs/S1N6H.md) | Insertion of Sensitive Information into Log File | 2 | 4 | 8 |
| [CWE-548](../../CWE-548%20Directory%20Listing/S1N6H.md) | Exposure of Information Through Directory Listing | 0 | 0 | 2 |
| [CWE-552](../../CWE-552%20Externally%20Accessible%20Files/S1N6H.md) | Files or Directories Accessible to External Parties | 0 | 0 | 10 |
| [CWE-561](../../CWE-561%20Dead%20Code/S1N6H.md) | Dead Code | 2 | 0 | 3 |
| [CWE-598](../../CWE-598%20Sensitive%20Data%20in%20Query%20Strings/S1N6H.md) | Use of HTTP Request With Sensitive Query String | 0 | 1 | 17 |
| [CWE-601](../../CWE-601%20Open%20Redirect/S1N6H.md) | URL Redirection to Untrusted Site | 0 | 2 | 69 |
| [CWE-611](../../CWE-611%20XXE/S1N6H.md) | Improper Restriction of XML External Entity Reference | 0 | 4 | 46 |
| [CWE-614](../../CWE-614%20Missing%20Secure%20Cookie%20Flag/S1N6H.md) | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | 0 | 1 | 0 |
| [CWE-639](../../CWE-639%20IDOR/S1N6H.md) | Authorization Bypass Through User-Controlled Key | 2 | 5 | 183 |
| [CWE-640](../../CWE-640%20Weak%20Password%20Recovery/S1N6H.md) | Weak Password Recovery Mechanism for Forgotten Password | 0 | 1 | 21 |
| [CWE-643](../../CWE-643%20XPath%20Injection/S1N6H.md) | Improper Neutralization of Data within XPath Expressions | 0 | 0 | 3 |
| [CWE-644](../../CWE-644%20HTTP%20Header%20Script%20Injection/S1N6H.md) | Improper Neutralization of HTTP Headers for Scripting Syntax | 0 | 0 | 1 |
| [CWE-653](../../CWE-653%20Improper%20Isolation/S1N6H.md) | Improper Isolation or Compartmentalization | 7 | 12 | 66 |
| [CWE-668](../../CWE-668%20Exposure%20to%20the%20Wrong%20Sphere/S1N6H.md) | Exposure of Resource to Wrong Sphere | 8 | 5 | 17 |
| [CWE-674](../../CWE-674%20Uncontrolled%20Recursion/S1N6H.md) | Uncontrolled Recursion | 0 | 0 | 1 |
| [CWE-693](../../CWE-693%20Protection%20Mechanism%20Failure/S1N6H.md) | Protection Mechanism Failure | 0 | 0 | 2 |
| [CWE-732](../../CWE-732%20Incorrect%20Resource%20Permissions/S1N6H.md) | Incorrect Permission Assignment for Critical Resource | 3 | 13 | 25 |
| [CWE-757](../../CWE-757%20Algorithm%20Downgrade/S1N6H.md) | Selection of Less-Secure Algorithm During Negotiation | 0 | 0 | 1 |
| [CWE-770](../../CWE-770%20Missing%20Resource%20Limits/S1N6H.md) | Allocation of Resources Without Limits or Throttling | 29 | 12 | 93 |
| [CWE-772](../../CWE-772%20Resource%20Leak/S1N6H.md) | Missing Release of Resource after Effective Lifetime | 0 | 0 | 1 |
| [CWE-776](../../CWE-776%20XML%20Entity%20Expansion/S1N6H.md) | Improper Restriction of Recursive Entity References in DTDs | 0 | 0 | 14 |
| [CWE-778](../../CWE-778%20Insufficient%20Logging/S1N6H.md) | Insufficient Logging | 17 | 13 | 10 |
| [CWE-787](../../CWE-787%20Out-of-Bounds%20Write/S1N6H.md) | Out-of-bounds Write | 0 | 0 | 8 |
| [CWE-798](../../CWE-798%20Hardcoded%20Credentials/S1N6H.md) | Use of Hard-coded Credentials | 17 | 31 | 43 |
| [CWE-829](../../CWE-829%20Untrusted%20Functionality%20Inclusion/S1N6H.md) | Inclusion of Functionality from Untrusted Control Sphere | 3 | 2 | 22 |
| [CWE-835](../../CWE-835%20Infinite%20Loop/S1N6H.md) | Loop with Unreachable Exit Condition | 2 | 0 | 5 |
| [CWE-841](../../CWE-841%20Improper%20Workflow%20Enforcement/S1N6H.md) | Improper Enforcement of Behavioral Workflow | 0 | 1 | 12 |
| [CWE-843](../../CWE-843%20Type%20Confusion/S1N6H.md) | Access of Resource Using Incompatible Type | 0 | 0 | 24 |
| [CWE-862](../../CWE-862%20Missing%20Authorization/S1N6H.md) | Missing Authorization | 0 | 1 | 15 |
| [CWE-915](../../CWE-915%20Mass%20Assignment/S1N6H.md) | Improperly Controlled Modification of Dynamically-Determined Object Attributes | 0 | 3 | 61 |
| [CWE-916](../../CWE-916%20Weak%20Password%20Hashing/S1N6H.md) | Use of Password Hash With Insufficient Computational Effort | 2 | 3 | 7 |
| [CWE-918](../../CWE-918%20SSRF/S1N6H.md) | Server-Side Request Forgery | 5 | 8 | 212 |
| [CWE-926](../../CWE-926%20Improper%20Android%20Component%20Export/S1N6H.md) | Improper Export of Android Application Components | 0 | 0 | 1 |
| [CWE-939](../../CWE-939%20Custom%20URL%20Scheme%20Authorization/S1N6H.md) | Improper Authorization in Handler for Custom URL Scheme | 0 | 0 | 1 |
| [CWE-942](../../CWE-942%20Permissive%20Cross-Domain%20Policy/S1N6H.md) | Permissive Cross-domain Security Policy with Untrusted Domains | 0 | 1 | 35 |
| [CWE-943](../../CWE-943%20Data%20Query%20Injection/S1N6H.md) | Improper Neutralization of Special Elements in Data Query Logic | 0 | 2 | 24 |
| [CWE-1004](../../CWE-1004%20Missing%20HttpOnly%20Cookie%20Flag/S1N6H.md) | Sensitive Cookie Without 'HttpOnly' Flag | 0 | 0 | 2 |
| [CWE-1021](../../CWE-1021%20Clickjacking/S1N6H.md) | Improper Restriction of Rendered UI Layers or Frames | 0 | 3 | 27 |
| [CWE-1188](../../CWE-1188%20Insecure%20Defaults/S1N6H.md) | Initialization of a Resource with an Insecure Default | 0 | 2 | 2 |
| [CWE-1236](../../CWE-1236%20CSV%20Formula%20Injection/S1N6H.md) | Improper Neutralization of Formula Elements in a CSV File | 0 | 0 | 14 |
| [CWE-1275](../../CWE-1275%20Improper%20SameSite%20Cookie%20Attribute/S1N6H.md) | Sensitive Cookie with Improper SameSite Attribute | 0 | 0 | 12 |
| [CWE-1321](../../CWE-1321%20Prototype%20Pollution/S1N6H.md) | Improperly Controlled Modification of Object Prototype Attributes | 0 | 2 | 33 |
| [CWE-1333](../../CWE-1333%20ReDoS/S1N6H.md) | Inefficient Regular Expression Complexity | 0 | 1 | 3 |
| [CWE-1336](../../CWE-1336%20Template%20Injection/S1N6H.md) | Improper Neutralization of Special Elements Used in a Template Engine | 0 | 2 | 52 |
| [CWE-1385](../../CWE-1385%20Missing%20WebSocket%20Origin%20Validation/S1N6H.md) | Missing Origin Validation in WebSockets | 0 | 0 | 13 |
| [CWE-1390](../../CWE-1390%20Weak%20Authentication/S1N6H.md) | Weak Authentication | 0 | 0 | 1 |
| [CWE-1392](../../CWE-1392%20Default%20Credentials/S1N6H.md) | Use of Default Credentials | 1 | 1 | 35 |
| [CWE-1393](../../CWE-1393%20Default%20Password/S1N6H.md) | Use of Default Password | 0 | 2 | 7 |
| [CWE-1395](../../CWE-1395%20Vulnerable%20Third-Party%20Component/S1N6H.md) | Dependency on Vulnerable Third-Party Component | 4 | 6 | 11 |
| [CWE-1426](../../CWE-1426%20Improper%20AI%20Output%20Validation/S1N6H.md) | Improper Validation of Generative AI Output | 0 | 0 | 4 |
| [CWE-1427](../../CWE-1427%20Prompt%20Injection/S1N6H.md) | Improper Neutralization of Input Used for LLM Prompting | 13 | 3 | 52 |
| [CWE-1465](../../CWE-1465%20Missing%20Session%20Invalidation%20on%20Logout/S1N6H.md) | Improper Session Invalidation after User Logout | 0 | 0 | 1 |
| [CWE-1469](../../CWE-1469%20Improper%20Credential%20Expiration%20Check/S1N6H.md) | Improper Check for Credential Expiration | 0 | 0 | 3 |
| [CWE-1472](../../CWE-1472%20Long-Lived%20Credential/S1N6H.md) | Generation of Credential with Long Expiration | 1 | 6 | 6 |
