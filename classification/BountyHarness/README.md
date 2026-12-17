# Bounty Harness skills by CWE

[Classification index](index.json) · [MIT license](LICENSE) · [CWE directory](../CWE-folders.md)

Of 48 distinct skills, 39 have a supported classification and 9 have no specific match. The index covers 56 weaknesses and one grouping. No document duplicated a file already in the collection.

## Published documents

- [agent-safety](../../CWE-1427%20Prompt%20Injection/zyphr-labs--bounty-harness/agent-safety/SKILL.md) under CWE-1427 Prompt Injection
- [reporting](../../CWE-212%20Incomplete%20Sensitive%20Data%20Removal/zyphr-labs--bounty-harness/reporting/SKILL.md) under CWE-212 Incomplete Sensitive Data Removal
- [scope-manager](../../CWE-212%20Incomplete%20Sensitive%20Data%20Removal/zyphr-labs--bounty-harness/scope-manager/SKILL.md) under CWE-212 Incomplete Sensitive Data Removal

These three documents retain their original bytes. The other 36 classified skills have metadata only. Operational testing guides, scripts and supporting workflows are excluded. References inside the copied documents may depend on the upstream project.

## How to read the index

Primary matches are inferred from the document text. CWE-840 is explicitly cited as a business logic grouping. The associated workflow issue is filed under CWE-841. CWE-79 appears in an example planning record. Both explicit references are marked separately from the inferred primary matches. A topic can reflect a preventive control, including redaction before storage or export. It does not imply a confirmed vulnerability.

Source revision `d594684bbbed52e2e0f894363b93ebbe7d9cba21` of `zyphr-labs/bounty-harness`. Lines start at one. Each record ID is the SHA-256 digest of the UTF-8 source path relative to the repository root. The index also contains a digest of each file.

Copyright © 2026 BountyHarness contributors.

## By weakness and grouping

| CWE folder | Primary | Related | Documents |
| --- | ---: | ---: | ---: |
| [CWE-20 Improper Input Validation](../../CWE-20%20Improper%20Input%20Validation/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-22 Path Traversal](../../CWE-22%20Path%20Traversal/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-77 Command Injection](../../CWE-77%20Command%20Injection/BountyHarness.md) | 1 | 0 | 1 |
| [CWE-79 XSS](../../CWE-79%20XSS/BountyHarness.md) | 1 | 5 | 6 |
| [CWE-88 Argument Injection](../../CWE-88%20Argument%20Injection/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-89 SQL Injection](../../CWE-89%20SQL%20Injection/BountyHarness.md) | 1 | 2 | 3 |
| [CWE-95 Eval Injection](../../CWE-95%20Eval%20Injection/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-116 Improper Output Encoding](../../CWE-116%20Improper%20Output%20Encoding/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-193 Off-by-One Error](../../CWE-193%20Off-by-One%20Error/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-200 Sensitive Information Exposure](../../CWE-200%20Sensitive%20Information%20Exposure/BountyHarness.md) | 3 | 2 | 5 |
| [CWE-212 Incomplete Sensitive Data Removal](../../CWE-212%20Incomplete%20Sensitive%20Data%20Removal/BountyHarness.md) | 11 | 4 | 15 |
| [CWE-269 Improper Privilege Management](../../CWE-269%20Improper%20Privilege%20Management/BountyHarness.md) | 2 | 4 | 6 |
| [CWE-284 Improper Access Control](../../CWE-284%20Improper%20Access%20Control/BountyHarness.md) | 1 | 0 | 1 |
| [CWE-285 Improper Authorization](../../CWE-285%20Improper%20Authorization/BountyHarness.md) | 0 | 3 | 3 |
| [CWE-287 Improper Authentication](../../CWE-287%20Improper%20Authentication/BountyHarness.md) | 1 | 4 | 5 |
| [CWE-294 Replay Authentication Bypass](../../CWE-294%20Replay%20Authentication%20Bypass/BountyHarness.md) | 0 | 3 | 3 |
| [CWE-295 Improper Certificate Validation](../../CWE-295%20Improper%20Certificate%20Validation/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-307 Excessive Authentication Attempts](../../CWE-307%20Excessive%20Authentication%20Attempts/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-319 Cleartext Transmission](../../CWE-319%20Cleartext%20Transmission/BountyHarness.md) | 1 | 0 | 1 |
| [CWE-345 Insufficient Data Authenticity Checks](../../CWE-345%20Insufficient%20Data%20Authenticity%20Checks/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-346 Origin Validation Error](../../CWE-346%20Origin%20Validation%20Error/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-347 Improper Signature Verification](../../CWE-347%20Improper%20Signature%20Verification/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-352 CSRF](../../CWE-352%20CSRF/BountyHarness.md) | 1 | 0 | 1 |
| [CWE-359 Private Information Exposure](../../CWE-359%20Private%20Information%20Exposure/BountyHarness.md) | 0 | 7 | 7 |
| [CWE-362 Race Condition](../../CWE-362%20Race%20Condition/BountyHarness.md) | 1 | 1 | 2 |
| [CWE-367 TOCTOU Race Condition](../../CWE-367%20TOCTOU%20Race%20Condition/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-400 Resource Exhaustion](../../CWE-400%20Resource%20Exhaustion/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-434 Unrestricted File Upload](../../CWE-434%20Unrestricted%20File%20Upload/BountyHarness.md) | 1 | 0 | 1 |
| [CWE-436 Interpretation Conflict](../../CWE-436%20Interpretation%20Conflict/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-444 HTTP Request Smuggling](../../CWE-444%20HTTP%20Request%20Smuggling/BountyHarness.md) | 1 | 0 | 1 |
| [CWE-502 Insecure Deserialization](../../CWE-502%20Insecure%20Deserialization/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-522 Insufficient Credential Protection](../../CWE-522%20Insufficient%20Credential%20Protection/BountyHarness.md) | 2 | 15 | 17 |
| [CWE-524 Sensitive Data in Cache](../../CWE-524%20Sensitive%20Data%20in%20Cache/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-540 Sensitive Data in Source Code](../../CWE-540%20Sensitive%20Data%20in%20Source%20Code/BountyHarness.md) | 1 | 2 | 3 |
| [CWE-611 XXE](../../CWE-611%20XXE/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-639 IDOR](../../CWE-639%20IDOR/BountyHarness.md) | 4 | 1 | 5 |
| [CWE-640 Weak Password Recovery](../../CWE-640%20Weak%20Password%20Recovery/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-653 Improper Isolation](../../CWE-653%20Improper%20Isolation/BountyHarness.md) | 0 | 3 | 3 |
| [CWE-668 Exposure to the Wrong Sphere](../../CWE-668%20Exposure%20to%20the%20Wrong%20Sphere/BountyHarness.md) | 1 | 0 | 1 |
| [CWE-770 Missing Resource Limits](../../CWE-770%20Missing%20Resource%20Limits/BountyHarness.md) | 0 | 3 | 3 |
| [CWE-798 Hardcoded Credentials](../../CWE-798%20Hardcoded%20Credentials/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-829 Untrusted Functionality Inclusion](../../CWE-829%20Untrusted%20Functionality%20Inclusion/BountyHarness.md) | 1 | 0 | 1 |
| [CWE-837 Improper Enforcement of Unique Actions](../../CWE-837%20Improper%20Enforcement%20of%20Unique%20Actions/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-840 Business Logic Errors](../../CWE-840%20Business%20Logic%20Errors/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-841 Improper Workflow Enforcement](../../CWE-841%20Improper%20Workflow%20Enforcement/BountyHarness.md) | 1 | 0 | 1 |
| [CWE-915 Mass Assignment](../../CWE-915%20Mass%20Assignment/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-917 Expression Language Injection](../../CWE-917%20Expression%20Language%20Injection/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-918 SSRF](../../CWE-918%20SSRF/BountyHarness.md) | 1 | 3 | 4 |
| [CWE-942 Permissive Cross-Domain Policy](../../CWE-942%20Permissive%20Cross-Domain%20Policy/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-943 Data Query Injection](../../CWE-943%20Data%20Query%20Injection/BountyHarness.md) | 0 | 2 | 2 |
| [CWE-1265 Unintended Reentrancy](../../CWE-1265%20Unintended%20Reentrancy/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-1275 Improper SameSite Cookie Attribute](../../CWE-1275%20Improper%20SameSite%20Cookie%20Attribute/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-1336 Template Injection](../../CWE-1336%20Template%20Injection/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-1426 Improper AI Output Validation](../../CWE-1426%20Improper%20AI%20Output%20Validation/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-1427 Prompt Injection](../../CWE-1427%20Prompt%20Injection/BountyHarness.md) | 2 | 0 | 2 |
| [CWE-1462 Improper Session Management](../../CWE-1462%20Improper%20Session%20Management/BountyHarness.md) | 0 | 1 | 1 |
| [CWE-1471 Parser Differential](../../CWE-1471%20Parser%20Differential/BountyHarness.md) | 0 | 1 | 1 |
