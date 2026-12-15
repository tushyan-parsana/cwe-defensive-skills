# CWE classification of listed skill manifests

The inventory covers 211 spreadsheet rows. The source coverage table records the outcome for each row, including protected statuses, repeated scopes and unavailable sources.

Across eligible GitHub paths, 182,655 distinct files had the name `SKILL.md` or `SKILLS.md` (case insensitive). Of those, 1,518 had directory names that supported a mapping to at least one of 35 MITRE weaknesses. The remaining 181,137 require content review or cover work with no single CWE. A path count can include mirrored skills, templates, indexes and format variants.

- [Source coverage](source-coverage.csv) tracks each spreadsheet row. A zero in the mapping column means the directory-name check found no supported mapping.
- [CWE counts](cwe-counts.csv) groups the mapped records by weakness. A record may appear in more than one group.
- [Manifest mappings](manifest-mappings.csv) gives each mapped record a stable identifier for its repository, revision and path. It records whether the evidence was a valid CWE ID, a MITRE name or a weakness-specific term. The taxonomy uses MITRE's 5.0 catalog.
- [Repository maintenance manifest](../Cross-cutting/netresearch-skill-repo/SKILL.md) and [security audit manifest](../Cross-cutting/netresearch-security-audit/SKILL.md) are the two source files extracted in this pass. Their companion source notes include attribution and classification.

Counts use unique repository, revision and path combinations. They include both defensive and offensive topics. A general label such as “penetration testing” or “security audit” has no automatic CWE assignment. The source-status column in the live sheet tracks completed file extractions separately from this metadata inventory.
