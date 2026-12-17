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
| [CWE-14](../../CWE-14/BriRussell.md) | Compiler Removal of Code to Clear Buffers | 0 | 0 | 0 | 1 |
| [CWE-20](../../CWE-20/BriRussell.md) | Improper Input Validation | 0 | 0 | 0 | 2 |
| [CWE-22](../../CWE-22/BriRussell.md) | Improper Limitation of a Pathname to a Restricted Directory | 0 | 1 | 0 | 2 |
| [CWE-77](../../CWE-77/BriRussell.md) | Improper Neutralization of Special Elements used in a Command | 0 | 0 | 0 | 3 |
| [CWE-79](../../CWE-79/BriRussell.md) | Improper Neutralization of Input During Web Page Generation | 0 | 0 | 0 | 5 |
| [CWE-89](../../CWE-89/BriRussell.md) | Improper Neutralization of Special Elements used in an SQL Command | 0 | 2 | 0 | 2 |
| [CWE-94](../../CWE-94/BriRussell.md) | Improper Control of Generation of Code | 0 | 2 | 0 | 0 |
| [CWE-119](../../CWE-119/BriRussell.md) | Improper Restriction of Operations within the Bounds of a Memory Buffer | 0 | 0 | 0 | 1 |
| [CWE-121](../../CWE-121/BriRussell.md) | Stack-based Buffer Overflow | 0 | 0 | 0 | 1 |
| [CWE-122](../../CWE-122/BriRussell.md) | Heap-based Buffer Overflow | 0 | 0 | 0 | 2 |
| [CWE-125](../../CWE-125/BriRussell.md) | Out-of-bounds Read | 0 | 0 | 0 | 2 |
| [CWE-129](../../CWE-129/BriRussell.md) | Improper Validation of Array Index | 0 | 0 | 0 | 1 |
| [CWE-134](../../CWE-134/BriRussell.md) | Use of Externally-Controlled Format String | 0 | 0 | 0 | 1 |
| [CWE-190](../../CWE-190/BriRussell.md) | Integer Overflow or Wraparound | 0 | 0 | 0 | 3 |
| [CWE-200](../../CWE-200/BriRussell.md) | Exposure of Sensitive Information to an Unauthorized Actor | 1 | 0 | 0 | 3 |
| [CWE-208](../../CWE-208/BriRussell.md) | Observable Timing Discrepancy | 0 | 1 | 0 | 0 |
| [CWE-209](../../CWE-209/BriRussell.md) | Generation of Error Message Containing Sensitive Information | 0 | 1 | 0 | 2 |
| [CWE-212](../../CWE-212/BriRussell.md) | Improper Removal of Sensitive Information Before Storage or Transfer | 0 | 2 | 0 | 0 |
| [CWE-226](../../CWE-226/BriRussell.md) | Sensitive Information in Resource Not Removed Before Reuse | 0 | 0 | 0 | 1 |
| [CWE-244](../../CWE-244/BriRussell.md) | Improper Clearing of Heap Memory Before Release | 0 | 0 | 0 | 1 |
| [CWE-248](../../CWE-248/BriRussell.md) | Uncaught Exception | 0 | 0 | 0 | 1 |
| [CWE-250](../../CWE-250/BriRussell.md) | Execution with Unnecessary Privileges | 1 | 0 | 0 | 0 |
| [CWE-269](../../CWE-269/BriRussell.md) | Improper Privilege Management | 2 | 6 | 0 | 5 |
| [CWE-284](../../CWE-284/BriRussell.md) | Improper Access Control | 0 | 0 | 0 | 2 |
| [CWE-285](../../CWE-285/BriRussell.md) | Improper Authorization | 0 | 1 | 0 | 3 |
| [CWE-287](../../CWE-287/BriRussell.md) | Improper Authentication | 0 | 2 | 0 | 2 |
| [CWE-294](../../CWE-294/BriRussell.md) | Authentication Bypass by Capture-replay | 0 | 2 | 0 | 1 |
| [CWE-295](../../CWE-295/BriRussell.md) | Improper Certificate Validation | 0 | 1 | 0 | 1 |
| [CWE-297](../../CWE-297/BriRussell.md) | Improper Validation of Certificate with Host Mismatch | 0 | 1 | 0 | 0 |
| [CWE-306](../../CWE-306/BriRussell.md) | Missing Authentication for Critical Functionality | 0 | 1 | 0 | 0 |
| [CWE-307](../../CWE-307/BriRussell.md) | Improper Restriction of Excessive Authentication Attempts | 1 | 3 | 0 | 3 |
| [CWE-308](../../CWE-308/BriRussell.md) | Use of Single-factor Authentication | 0 | 7 | 0 | 1 |
| [CWE-312](../../CWE-312/BriRussell.md) | Cleartext Storage of Sensitive Information | 3 | 4 | 0 | 1 |
| [CWE-319](../../CWE-319/BriRussell.md) | Cleartext Transmission of Sensitive Information | 0 | 4 | 0 | 1 |
| [CWE-321](../../CWE-321/BriRussell.md) | Use of Hard-coded Cryptographic Key | 0 | 0 | 0 | 1 |
| [CWE-323](../../CWE-323/BriRussell.md) | Reusing a Nonce, Key Pair in Encryption | 0 | 1 | 0 | 1 |
| [CWE-326](../../CWE-326/BriRussell.md) | Inadequate Encryption Strength | 0 | 1 | 0 | 0 |
| [CWE-327](../../CWE-327/BriRussell.md) | Use of a Broken or Risky Cryptographic Algorithm | 0 | 1 | 0 | 2 |
| [CWE-328](../../CWE-328/BriRussell.md) | Use of Weak Hash | 0 | 1 | 0 | 1 |
| [CWE-329](../../CWE-329/BriRussell.md) | Generation of Predictable IV with CBC Mode | 0 | 1 | 0 | 0 |
| [CWE-330](../../CWE-330/BriRussell.md) | Use of Insufficiently Random Values | 0 | 1 | 0 | 0 |
| [CWE-338](../../CWE-338/BriRussell.md) | Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) | 1 | 0 | 0 | 1 |
| [CWE-346](../../CWE-346/BriRussell.md) | Origin Validation Error | 0 | 0 | 0 | 2 |
| [CWE-347](../../CWE-347/BriRussell.md) | Improper Verification of Cryptographic Signature | 0 | 4 | 0 | 0 |
| [CWE-352](../../CWE-352/BriRussell.md) | Cross-Site Request Forgery | 0 | 1 | 0 | 3 |
| [CWE-359](../../CWE-359/BriRussell.md) | Exposure of Private Personal Information to an Unauthorized Actor | 1 | 3 | 0 | 0 |
| [CWE-362](../../CWE-362/BriRussell.md) | Concurrent Execution using Shared Resource with Improper Synchronization | 0 | 0 | 0 | 2 |
| [CWE-367](../../CWE-367/BriRussell.md) | Time-of-check Time-of-use (TOCTOU) Race Condition | 0 | 0 | 0 | 3 |
| [CWE-384](../../CWE-384/BriRussell.md) | Session Fixation | 0 | 0 | 0 | 1 |
| [CWE-390](../../CWE-390/BriRussell.md) | Detection of Error Condition Without Action | 0 | 0 | 0 | 1 |
| [CWE-400](../../CWE-400/BriRussell.md) | Uncontrolled Resource Consumption | 0 | 2 | 0 | 2 |
| [CWE-415](../../CWE-415/BriRussell.md) | Double Free | 0 | 0 | 0 | 2 |
| [CWE-416](../../CWE-416/BriRussell.md) | Use After Free | 0 | 0 | 0 | 2 |
| [CWE-436](../../CWE-436/BriRussell.md) | Interpretation Conflict | 0 | 0 | 0 | 1 |
| [CWE-457](../../CWE-457/BriRussell.md) | Use of Uninitialized Variable | 0 | 0 | 0 | 1 |
| [CWE-476](../../CWE-476/BriRussell.md) | NULL Pointer Dereference | 0 | 0 | 0 | 2 |
| [CWE-494](../../CWE-494/BriRussell.md) | Download of Code Without Integrity Check | 0 | 1 | 0 | 0 |
| [CWE-502](../../CWE-502/BriRussell.md) | Deserialization of Untrusted Data | 0 | 1 | 0 | 2 |
| [CWE-521](../../CWE-521/BriRussell.md) | Weak Password Requirements | 0 | 2 | 0 | 1 |
| [CWE-522](../../CWE-522/BriRussell.md) | Insufficiently Protected Credentials | 0 | 3 | 0 | 2 |
| [CWE-532](../../CWE-532/BriRussell.md) | Insertion of Sensitive Information into Log File | 0 | 3 | 0 | 1 |
| [CWE-540](../../CWE-540/BriRussell.md) | Inclusion of Sensitive Information in Source Code | 0 | 2 | 0 | 1 |
| [CWE-552](../../CWE-552/BriRussell.md) | Files or Directories Accessible to External Parties | 0 | 0 | 0 | 1 |
| [CWE-598](../../CWE-598/BriRussell.md) | Use of HTTP Request With Sensitive Query String | 0 | 0 | 0 | 1 |
| [CWE-601](../../CWE-601/BriRussell.md) | URL Redirection to Untrusted Site | 0 | 0 | 0 | 5 |
| [CWE-611](../../CWE-611/BriRussell.md) | Improper Restriction of XML External Entity Reference | 0 | 0 | 0 | 1 |
| [CWE-614](../../CWE-614/BriRussell.md) | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | 0 | 0 | 0 | 1 |
| [CWE-617](../../CWE-617/BriRussell.md) | Reachable Assertion | 0 | 0 | 0 | 1 |
| [CWE-639](../../CWE-639/BriRussell.md) | Authorization Bypass Through User-Controlled Key | 0 | 1 | 0 | 7 |
| [CWE-653](../../CWE-653/BriRussell.md) | Improper Isolation or Compartmentalization | 0 | 1 | 0 | 2 |
| [CWE-668](../../CWE-668/BriRussell.md) | Exposure of Resource to Wrong Sphere | 0 | 1 | 0 | 0 |
| [CWE-674](../../CWE-674/BriRussell.md) | Uncontrolled Recursion | 0 | 0 | 0 | 1 |
| [CWE-732](../../CWE-732/BriRussell.md) | Incorrect Permission Assignment for Critical Resource | 1 | 0 | 0 | 1 |
| [CWE-770](../../CWE-770/BriRussell.md) | Allocation of Resources Without Limits or Throttling | 0 | 3 | 0 | 4 |
| [CWE-778](../../CWE-778/BriRussell.md) | Insufficient Logging | 2 | 6 | 0 | 3 |
| [CWE-787](../../CWE-787/BriRussell.md) | Out-of-bounds Write | 0 | 0 | 0 | 2 |
| [CWE-798](../../CWE-798/BriRussell.md) | Use of Hard-coded Credentials | 0 | 2 | 0 | 2 |
| [CWE-829](../../CWE-829/BriRussell.md) | Inclusion of Functionality from Untrusted Control Sphere | 1 | 2 | 0 | 2 |
| [CWE-841](../../CWE-841/BriRussell.md) | Improper Enforcement of Behavioral Workflow | 0 | 0 | 0 | 1 |
| [CWE-843](../../CWE-843/BriRussell.md) | Access of Resource Using Incompatible Type | 0 | 0 | 0 | 2 |
| [CWE-862](../../CWE-862/BriRussell.md) | Missing Authorization | 0 | 0 | 0 | 3 |
| [CWE-863](../../CWE-863/BriRussell.md) | Incorrect Authorization | 0 | 0 | 0 | 1 |
| [CWE-908](../../CWE-908/BriRussell.md) | Use of Uninitialized Resource | 0 | 0 | 0 | 1 |
| [CWE-915](../../CWE-915/BriRussell.md) | Improperly Controlled Modification of Dynamically-Determined Object Attributes | 0 | 2 | 0 | 2 |
| [CWE-916](../../CWE-916/BriRussell.md) | Use of Password Hash With Insufficient Computational Effort | 0 | 1 | 0 | 1 |
| [CWE-918](../../CWE-918/BriRussell.md) | Server-Side Request Forgery | 1 | 1 | 0 | 4 |
| [CWE-922](../../CWE-922/BriRussell.md) | Insecure Storage of Sensitive Information | 0 | 0 | 0 | 1 |
| [CWE-942](../../CWE-942/BriRussell.md) | Permissive Cross-domain Security Policy with Untrusted Domains | 0 | 0 | 0 | 3 |
| [CWE-943](../../CWE-943/BriRussell.md) | Improper Neutralization of Special Elements in Data Query Logic | 0 | 0 | 0 | 1 |
| [CWE-1004](../../CWE-1004/BriRussell.md) | Sensitive Cookie Without 'HttpOnly' Flag | 0 | 0 | 0 | 1 |
| [CWE-1021](../../CWE-1021/BriRussell.md) | Improper Restriction of Rendered UI Layers or Frames | 0 | 0 | 0 | 2 |
| [CWE-1104](../../CWE-1104/BriRussell.md) | Use of Unmaintained Third Party Components | 0 | 1 | 0 | 0 |
| [CWE-1188](../../CWE-1188/BriRussell.md) | Initialization of a Resource with an Insecure Default | 0 | 1 | 0 | 1 |
| [CWE-1275](../../CWE-1275/BriRussell.md) | Sensitive Cookie with Improper SameSite Attribute | 0 | 0 | 0 | 1 |
| [CWE-1321](../../CWE-1321/BriRussell.md) | Improperly Controlled Modification of Object Prototype Attributes | 0 | 1 | 0 | 0 |
| [CWE-1333](../../CWE-1333/BriRussell.md) | Inefficient Regular Expression Complexity | 0 | 1 | 0 | 1 |
| [CWE-1336](../../CWE-1336/BriRussell.md) | Improper Neutralization of Special Elements Used in a Template Engine | 0 | 0 | 0 | 3 |
| [CWE-1392](../../CWE-1392/BriRussell.md) | Use of Default Credentials | 0 | 0 | 0 | 1 |
| [CWE-1395](../../CWE-1395/BriRussell.md) | Dependency on Vulnerable Third-Party Component | 2 | 2 | 0 | 2 |
| [CWE-1426](../../CWE-1426/BriRussell.md) | Improper Validation of Generative AI Output | 0 | 0 | 0 | 1 |
| [CWE-1427](../../CWE-1427/BriRussell.md) | Improper Neutralization of Input Used for LLM Prompting | 2 | 3 | 0 | 1 |
| [CWE-1463](../../CWE-1463/BriRussell.md) | Insufficient Session Timeout Value | 0 | 2 | 0 | 0 |
| [CWE-1472](../../CWE-1472/BriRussell.md) | Generation of Credential with Long Expiration | 0 | 2 | 0 | 4 |
