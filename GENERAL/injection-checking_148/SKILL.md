---
name: injection-checking
description: >-
  Entry P1 category router for injection testing. Use when routing between XSS,
  SQLi, SSRF, XXE, SSTI, command injection, and NoSQL injection workflows based
  on how attacker-controlled input is consumed.
---

# Injection Testing Router

This is the routing entry point when input reaches a dangerous interpreter or execution environment.

After confirming this is an injection-class issue, use it to decide whether it is mainly browser context, database, template engine, server-side requests, XML parsing, or system commands.

## When to Use

- Input reaches HTML, JS, SQL, templates, URL fetchers, XML parsers, or shell
- You have not yet decided whether to start with XSS, SQLi, SSRF, XXE, SSTI, CMDi, or NoSQL
- You need to choose the correct deep-topic skill based on input flow

## Skill Map

- [XSS Cross Site Scripting](../../CWE-79/xss-cross-site-scripting_148/SKILL.md)
- [SQLi SQL Injection](../../CWE-89/sqli-sql-injection_148/SKILL.md)
- [SSRF Server Side Request Forgery](../../CWE-918/ssrf-server-side-request-forgery_148/SKILL.md)
- [XXE XML External Entity](../../CWE-611/xxe-xml-external-entity_148/SKILL.md)
- [SSTI Server Side Template Injection](../../CWE-1336/ssti-server-side-template-injection_148/SKILL.md)
- [CMDi Command Injection](../../CWE-78/cmdi-command-injection_148/SKILL.md)
- [NoSQL Injection](../../CWE-943/nosql-injection_148/SKILL.md)
- [Deserialization Insecure](../../CWE-502/deserialization-insecure_148/SKILL.md)
- [JNDI Injection](../../CWE-74/jndi-injection_148/SKILL.md)
- [Expression Language Injection](../../CWE-917/expression-language-injection_148/SKILL.md)
- [CRLF Injection](../../CWE-93/crlf-injection_148/SKILL.md)
- [Extra Injection Types (SSI, LDAP, XPath)](./EXTRA_INJECTION_TYPES.md)
- [Request Smuggling](../../CWE-444/request-smuggling_148/SKILL.md)
- [Prototype Pollution](../../CWE-1321/prototype-pollution_148/SKILL.md)
- [Type Juggling](../../CWE-697/type-juggling_148/SKILL.md)
- [HTTP Parameter Pollution](../../CWE-235/http-parameter-pollution_148/SKILL.md)
- [XSLT Injection](../../CWE-91/xslt-injection_148/SKILL.md)
- [CSV Formula Injection](../../CWE-1236/csv-formula-injection_148/SKILL.md)

## Recommended Flow

1. First identify the final sink of the input
2. Then choose the topic skill that best matches that interpreter
3. Small payload samples and quick triage are merged into each main skill; no extra payload router is needed

## Related Categories

- [file-access-vuln](../file-access-vuln_148/SKILL.md)