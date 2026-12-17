# Bri Russell’s cybersecurity skills by CWE

[Source snapshot](https://github.com/briiirussell/cybersecurity-skills/tree/b19875422c1388db8c14d91ba7c1f8343e98c48b) · [Classification index](index.json) · [MIT license](LICENSE) · [MITRE CWE](https://cwe.mitre.org/data/downloads.html)

Of the 42 skills in the snapshot, 35 have supported matches across 103 CWE IDs. Seven cite specific CWE numbers and 28 have inferred primary matches. The remaining 7 are listed under `unassigned` in the index.

## What changed

- 19 new copies preserve the upstream file bytes. 10 use a revision suffix because the collection already includes older versions with the same skill names.
- 16 skills have classification records only. This includes material held for operational security review and a document already in the collection.
- Three source documents already exist byte for byte. One has a CWE match and two are unassigned. None was copied again.

## How to read the index

Explicit CWE numbers take priority. Inferred matches use skill titles, descriptions, headings, specific controls and reviewed mentions. General permission checks and links to other skills alone do not qualify. The first topic is the primary match. Line numbers refer to the upstream snapshot. These labels describe topics and do not establish that a vulnerability exists.

The index accounts for each source path once. The record ID is the SHA-256 digest of the UTF-8 repository-relative path. The content digest covers the original file bytes. Related matches point to the primary copy. Only skill documents are collected, so links inside those documents may require the upstream supporting files.

Copyright © 2026 Bri Russell. The original [MIT license](LICENSE) accompanies these documents.

## Browse by CWE

| CWE | Topic | New primary | New related | Existing | Classification only |
| --- | --- | ---: | ---: | ---: | ---: |
| [CWE-14](../../CWE-14%20Compiler%20Removal%20of%20Buffer%20Clearing/BriRussell.md) | Compiler Removal of Code to Clear Buffers | 0 | 0 | 0 | 1 |
| [CWE-20](../../CWE-20%20Improper%20Input%20Validation/BriRussell.md) | Improper Input Validation | 0 | 0 | 0 | 2 |
| [CWE-22](../../CWE-22%20Path%20Traversal/BriRussell.md) | Improper Limitation of a Pathname to a Restricted Directory | 0 | 1 | 0 | 2 |
| [CWE-77](../../CWE-77%20Command%20Injection/BriRussell.md) | Improper Neutralization of Special Elements used in a Command | 0 | 0 | 0 | 3 |
| [CWE-79](../../CWE-79%20XSS/BriRussell.md) | Improper Neutralization of Input During Web Page Generation | 0 | 0 | 0 | 5 |
| [CWE-89](../../CWE-89%20SQL%20Injection/BriRussell.md) | Improper Neutralization of Special Elements used in an SQL Command | 0 | 2 | 0 | 2 |
| [CWE-94](../../CWE-94%20Code%20Injection/BriRussell.md) | Improper Control of Generation of Code | 0 | 2 | 0 | 0 |
| [CWE-119](../../CWE-119%20Buffer%20Bounds%20Errors/BriRussell.md) | Improper Restriction of Operations within the Bounds of a Memory Buffer | 0 | 0 | 0 | 1 |
| [CWE-121](../../CWE-121%20Stack%20Buffer%20Overflow/BriRussell.md) | Stack-based Buffer Overflow | 0 | 0 | 0 | 1 |
| [CWE-122](../../CWE-122%20Heap%20Buffer%20Overflow/BriRussell.md) | Heap-based Buffer Overflow | 0 | 0 | 0 | 2 |
| [CWE-125](../../CWE-125%20Out-of-Bounds%20Read/BriRussell.md) | Out-of-bounds Read | 0 | 0 | 0 | 2 |
| [CWE-129](../../CWE-129%20Improper%20Array%20Index%20Validation/BriRussell.md) | Improper Validation of Array Index | 0 | 0 | 0 | 1 |
| [CWE-134](../../CWE-134%20Uncontrolled%20Format%20String/BriRussell.md) | Use of Externally-Controlled Format String | 0 | 0 | 0 | 1 |
| [CWE-190](../../CWE-190%20Integer%20Overflow/BriRussell.md) | Integer Overflow or Wraparound | 0 | 0 | 0 | 3 |
| [CWE-200](../../CWE-200%20Sensitive%20Information%20Exposure/BriRussell.md) | Exposure of Sensitive Information to an Unauthorized Actor | 1 | 0 | 0 | 3 |
| [CWE-208](../../CWE-208%20Timing%20Side%20Channel/BriRussell.md) | Observable Timing Discrepancy | 0 | 1 | 0 | 0 |
| [CWE-209](../../CWE-209%20Sensitive%20Data%20in%20Error%20Messages/BriRussell.md) | Generation of Error Message Containing Sensitive Information | 0 | 1 | 0 | 2 |
| [CWE-212](../../CWE-212%20Incomplete%20Sensitive%20Data%20Removal/BriRussell.md) | Improper Removal of Sensitive Information Before Storage or Transfer | 0 | 2 | 0 | 0 |
| [CWE-226](../../CWE-226%20Data%20Exposure%20on%20Resource%20Reuse/BriRussell.md) | Sensitive Information in Resource Not Removed Before Reuse | 0 | 0 | 0 | 1 |
| [CWE-244](../../CWE-244%20Incomplete%20Heap%20Clearing/BriRussell.md) | Improper Clearing of Heap Memory Before Release | 0 | 0 | 0 | 1 |
| [CWE-248](../../CWE-248%20Uncaught%20Exception/BriRussell.md) | Uncaught Exception | 0 | 0 | 0 | 1 |
| [CWE-250](../../CWE-250%20Unnecessary%20Privileges/BriRussell.md) | Execution with Unnecessary Privileges | 1 | 0 | 0 | 0 |
| [CWE-269](../../CWE-269%20Improper%20Privilege%20Management/BriRussell.md) | Improper Privilege Management | 2 | 6 | 0 | 5 |
| [CWE-284](../../CWE-284%20Improper%20Access%20Control/BriRussell.md) | Improper Access Control | 0 | 0 | 0 | 2 |
| [CWE-285](../../CWE-285%20Improper%20Authorization/BriRussell.md) | Improper Authorization | 0 | 1 | 0 | 3 |
| [CWE-287](../../CWE-287%20Improper%20Authentication/BriRussell.md) | Improper Authentication | 0 | 2 | 0 | 2 |
| [CWE-294](../../CWE-294%20Replay%20Authentication%20Bypass/BriRussell.md) | Authentication Bypass by Capture-replay | 0 | 2 | 0 | 1 |
| [CWE-295](../../CWE-295%20Improper%20Certificate%20Validation/BriRussell.md) | Improper Certificate Validation | 0 | 1 | 0 | 1 |
| [CWE-297](../../CWE-297%20Certificate%20Hostname%20Mismatch/BriRussell.md) | Improper Validation of Certificate with Host Mismatch | 0 | 1 | 0 | 0 |
| [CWE-306](../../CWE-306%20Missing%20Authentication/BriRussell.md) | Missing Authentication for Critical Functionality | 0 | 1 | 0 | 0 |
| [CWE-307](../../CWE-307%20Excessive%20Authentication%20Attempts/BriRussell.md) | Improper Restriction of Excessive Authentication Attempts | 1 | 3 | 0 | 3 |
| [CWE-308](../../CWE-308%20Single-Factor%20Authentication/BriRussell.md) | Use of Single-factor Authentication | 0 | 7 | 0 | 1 |
| [CWE-312](../../CWE-312%20Cleartext%20Storage/BriRussell.md) | Cleartext Storage of Sensitive Information | 3 | 4 | 0 | 1 |
| [CWE-319](../../CWE-319%20Cleartext%20Transmission/BriRussell.md) | Cleartext Transmission of Sensitive Information | 0 | 4 | 0 | 1 |
| [CWE-321](../../CWE-321%20Hardcoded%20Cryptographic%20Key/BriRussell.md) | Use of Hard-coded Cryptographic Key | 0 | 0 | 0 | 1 |
| [CWE-323](../../CWE-323%20Nonce%20Reuse/BriRussell.md) | Reusing a Nonce, Key Pair in Encryption | 0 | 1 | 0 | 1 |
| [CWE-326](../../CWE-326%20Inadequate%20Encryption%20Strength/BriRussell.md) | Inadequate Encryption Strength | 0 | 1 | 0 | 0 |
| [CWE-327](../../CWE-327%20Weak%20Cryptographic%20Algorithm/BriRussell.md) | Use of a Broken or Risky Cryptographic Algorithm | 0 | 1 | 0 | 2 |
| [CWE-328](../../CWE-328%20Weak%20Hash/BriRussell.md) | Use of Weak Hash | 0 | 1 | 0 | 1 |
| [CWE-329](../../CWE-329%20Predictable%20CBC%20IV/BriRussell.md) | Generation of Predictable IV with CBC Mode | 0 | 1 | 0 | 0 |
| [CWE-330](../../CWE-330%20Insufficient%20Randomness/BriRussell.md) | Use of Insufficiently Random Values | 0 | 1 | 0 | 0 |
| [CWE-338](../../CWE-338%20Weak%20PRNG/BriRussell.md) | Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) | 1 | 0 | 0 | 1 |
| [CWE-346](../../CWE-346%20Origin%20Validation%20Error/BriRussell.md) | Origin Validation Error | 0 | 0 | 0 | 2 |
| [CWE-347](../../CWE-347%20Improper%20Signature%20Verification/BriRussell.md) | Improper Verification of Cryptographic Signature | 0 | 4 | 0 | 0 |
| [CWE-352](../../CWE-352%20CSRF/BriRussell.md) | Cross-Site Request Forgery | 0 | 1 | 0 | 3 |
| [CWE-359](../../CWE-359%20Private%20Information%20Exposure/BriRussell.md) | Exposure of Private Personal Information to an Unauthorized Actor | 1 | 3 | 0 | 0 |
| [CWE-362](../../CWE-362%20Race%20Condition/BriRussell.md) | Concurrent Execution using Shared Resource with Improper Synchronization | 0 | 0 | 0 | 2 |
| [CWE-367](../../CWE-367%20TOCTOU%20Race%20Condition/BriRussell.md) | Time-of-check Time-of-use (TOCTOU) Race Condition | 0 | 0 | 0 | 3 |
| [CWE-384](../../CWE-384%20Session%20Fixation/BriRussell.md) | Session Fixation | 0 | 0 | 0 | 1 |
| [CWE-390](../../CWE-390%20Ignored%20Error/BriRussell.md) | Detection of Error Condition Without Action | 0 | 0 | 0 | 1 |
| [CWE-400](../../CWE-400%20Resource%20Exhaustion/BriRussell.md) | Uncontrolled Resource Consumption | 0 | 2 | 0 | 2 |
| [CWE-415](../../CWE-415%20Double%20Free/BriRussell.md) | Double Free | 0 | 0 | 0 | 2 |
| [CWE-416](../../CWE-416%20Use%20After%20Free/BriRussell.md) | Use After Free | 0 | 0 | 0 | 2 |
| [CWE-436](../../CWE-436%20Interpretation%20Conflict/BriRussell.md) | Interpretation Conflict | 0 | 0 | 0 | 1 |
| [CWE-457](../../CWE-457%20Uninitialized%20Variable%20Use/BriRussell.md) | Use of Uninitialized Variable | 0 | 0 | 0 | 1 |
| [CWE-476](../../CWE-476%20NULL%20Pointer%20Dereference/BriRussell.md) | NULL Pointer Dereference | 0 | 0 | 0 | 2 |
| [CWE-494](../../CWE-494%20Download%20Without%20Integrity%20Check/BriRussell.md) | Download of Code Without Integrity Check | 0 | 1 | 0 | 0 |
| [CWE-502](../../CWE-502%20Insecure%20Deserialization/BriRussell.md) | Deserialization of Untrusted Data | 0 | 1 | 0 | 2 |
| [CWE-521](../../CWE-521%20Weak%20Password%20Requirements/BriRussell.md) | Weak Password Requirements | 0 | 2 | 0 | 1 |
| [CWE-522](../../CWE-522%20Insufficient%20Credential%20Protection/BriRussell.md) | Insufficiently Protected Credentials | 0 | 3 | 0 | 2 |
| [CWE-532](../../CWE-532%20Sensitive%20Data%20in%20Logs/BriRussell.md) | Insertion of Sensitive Information into Log File | 0 | 3 | 0 | 1 |
| [CWE-540](../../CWE-540%20Sensitive%20Data%20in%20Source%20Code/BriRussell.md) | Inclusion of Sensitive Information in Source Code | 0 | 2 | 0 | 1 |
| [CWE-552](../../CWE-552%20Externally%20Accessible%20Files/BriRussell.md) | Files or Directories Accessible to External Parties | 0 | 0 | 0 | 1 |
| [CWE-598](../../CWE-598%20Sensitive%20Data%20in%20Query%20Strings/BriRussell.md) | Use of HTTP Request With Sensitive Query String | 0 | 0 | 0 | 1 |
| [CWE-601](../../CWE-601%20Open%20Redirect/BriRussell.md) | URL Redirection to Untrusted Site | 0 | 0 | 0 | 5 |
| [CWE-611](../../CWE-611%20XXE/BriRussell.md) | Improper Restriction of XML External Entity Reference | 0 | 0 | 0 | 1 |
| [CWE-614](../../CWE-614%20Missing%20Secure%20Cookie%20Flag/BriRussell.md) | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | 0 | 0 | 0 | 1 |
| [CWE-617](../../CWE-617%20Reachable%20Assertion/BriRussell.md) | Reachable Assertion | 0 | 0 | 0 | 1 |
| [CWE-639](../../CWE-639%20IDOR/BriRussell.md) | Authorization Bypass Through User-Controlled Key | 0 | 1 | 0 | 7 |
| [CWE-653](../../CWE-653%20Improper%20Isolation/BriRussell.md) | Improper Isolation or Compartmentalization | 0 | 1 | 0 | 2 |
| [CWE-668](../../CWE-668%20Exposure%20to%20the%20Wrong%20Sphere/BriRussell.md) | Exposure of Resource to Wrong Sphere | 0 | 1 | 0 | 0 |
| [CWE-674](../../CWE-674%20Uncontrolled%20Recursion/BriRussell.md) | Uncontrolled Recursion | 0 | 0 | 0 | 1 |
| [CWE-732](../../CWE-732%20Incorrect%20Resource%20Permissions/BriRussell.md) | Incorrect Permission Assignment for Critical Resource | 1 | 0 | 0 | 1 |
| [CWE-770](../../CWE-770%20Missing%20Resource%20Limits/BriRussell.md) | Allocation of Resources Without Limits or Throttling | 0 | 3 | 0 | 4 |
| [CWE-778](../../CWE-778%20Insufficient%20Logging/BriRussell.md) | Insufficient Logging | 2 | 6 | 0 | 3 |
| [CWE-787](../../CWE-787%20Out-of-Bounds%20Write/BriRussell.md) | Out-of-bounds Write | 0 | 0 | 0 | 2 |
| [CWE-798](../../CWE-798%20Hardcoded%20Credentials/BriRussell.md) | Use of Hard-coded Credentials | 0 | 2 | 0 | 2 |
| [CWE-829](../../CWE-829%20Untrusted%20Functionality%20Inclusion/BriRussell.md) | Inclusion of Functionality from Untrusted Control Sphere | 1 | 2 | 0 | 2 |
| [CWE-841](../../CWE-841%20Improper%20Workflow%20Enforcement/BriRussell.md) | Improper Enforcement of Behavioral Workflow | 0 | 0 | 0 | 1 |
| [CWE-843](../../CWE-843%20Type%20Confusion/BriRussell.md) | Access of Resource Using Incompatible Type | 0 | 0 | 0 | 2 |
| [CWE-862](../../CWE-862%20Missing%20Authorization/BriRussell.md) | Missing Authorization | 0 | 0 | 0 | 3 |
| [CWE-863](../../CWE-863%20Incorrect%20Authorization/BriRussell.md) | Incorrect Authorization | 0 | 0 | 0 | 1 |
| [CWE-908](../../CWE-908%20Uninitialized%20Resource%20Use/BriRussell.md) | Use of Uninitialized Resource | 0 | 0 | 0 | 1 |
| [CWE-915](../../CWE-915%20Mass%20Assignment/BriRussell.md) | Improperly Controlled Modification of Dynamically-Determined Object Attributes | 0 | 2 | 0 | 2 |
| [CWE-916](../../CWE-916%20Weak%20Password%20Hashing/BriRussell.md) | Use of Password Hash With Insufficient Computational Effort | 0 | 1 | 0 | 1 |
| [CWE-918](../../CWE-918%20SSRF/BriRussell.md) | Server-Side Request Forgery | 1 | 1 | 0 | 4 |
| [CWE-922](../../CWE-922%20Insecure%20Data%20Storage/BriRussell.md) | Insecure Storage of Sensitive Information | 0 | 0 | 0 | 1 |
| [CWE-942](../../CWE-942%20Permissive%20Cross-Domain%20Policy/BriRussell.md) | Permissive Cross-domain Security Policy with Untrusted Domains | 0 | 0 | 0 | 3 |
| [CWE-943](../../CWE-943%20Data%20Query%20Injection/BriRussell.md) | Improper Neutralization of Special Elements in Data Query Logic | 0 | 0 | 0 | 1 |
| [CWE-1004](../../CWE-1004%20Missing%20HttpOnly%20Cookie%20Flag/BriRussell.md) | Sensitive Cookie Without 'HttpOnly' Flag | 0 | 0 | 0 | 1 |
| [CWE-1021](../../CWE-1021%20Clickjacking/BriRussell.md) | Improper Restriction of Rendered UI Layers or Frames | 0 | 0 | 0 | 2 |
| [CWE-1104](../../CWE-1104%20Unmaintained%20Third-Party%20Components/BriRussell.md) | Use of Unmaintained Third Party Components | 0 | 1 | 0 | 0 |
| [CWE-1188](../../CWE-1188%20Insecure%20Defaults/BriRussell.md) | Initialization of a Resource with an Insecure Default | 0 | 1 | 0 | 1 |
| [CWE-1275](../../CWE-1275%20Improper%20SameSite%20Cookie%20Attribute/BriRussell.md) | Sensitive Cookie with Improper SameSite Attribute | 0 | 0 | 0 | 1 |
| [CWE-1321](../../CWE-1321%20Prototype%20Pollution/BriRussell.md) | Improperly Controlled Modification of Object Prototype Attributes | 0 | 1 | 0 | 0 |
| [CWE-1333](../../CWE-1333%20ReDoS/BriRussell.md) | Inefficient Regular Expression Complexity | 0 | 1 | 0 | 1 |
| [CWE-1336](../../CWE-1336%20Template%20Injection/BriRussell.md) | Improper Neutralization of Special Elements Used in a Template Engine | 0 | 0 | 0 | 3 |
| [CWE-1392](../../CWE-1392%20Default%20Credentials/BriRussell.md) | Use of Default Credentials | 0 | 0 | 0 | 1 |
| [CWE-1395](../../CWE-1395%20Vulnerable%20Third-Party%20Component/BriRussell.md) | Dependency on Vulnerable Third-Party Component | 2 | 2 | 0 | 2 |
| [CWE-1426](../../CWE-1426%20Improper%20AI%20Output%20Validation/BriRussell.md) | Improper Validation of Generative AI Output | 0 | 0 | 0 | 1 |
| [CWE-1427](../../CWE-1427%20Prompt%20Injection/BriRussell.md) | Improper Neutralization of Input Used for LLM Prompting | 2 | 3 | 0 | 1 |
| [CWE-1463](../../CWE-1463%20Insufficient%20Session%20Timeout/BriRussell.md) | Insufficient Session Timeout Value | 0 | 2 | 0 | 0 |
| [CWE-1472](../../CWE-1472%20Long-Lived%20Credential/BriRussell.md) | Generation of Credential with Long Expiration | 0 | 2 | 0 | 4 |
