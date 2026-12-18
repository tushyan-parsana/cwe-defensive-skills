---
name: bug-bounty-dns-stochastic-bruteforce
cwe: [CWE-94]
description: Fuerza bruta estocÃ¡stica y permutaciÃ³n de nombres DNS. Uso de subbrute, massthresh y diccionarios de resoluciÃ³n masiva para descubrir subdominios no indexados.
---

# Skill: Stochastic DNS Bruteforcing & Permutations

Esta habilidad capacita al agente para realizar pruebas de fuerza bruta DNS activas y permutaciones de palabras clave (`dev`, `staging`, `test`, `api`, `v1`, `v2`, `admin`) para descubrir subdominios vÃ¡lidos que no figuran en ninguna fuente pasiva u OSINT.

## ðŸ“Œ PermutaciÃ³n y AlteraciÃ³n de Nombres

### 1. InserciÃ³n de Prefijos y Sufijos
- `target-dev.com`, `dev.target.com`, `target-staging.com`, `api-target.com`.

### 2. Fuerza Bruta Masiva con Resolutores DNS
- Utilizar resolutores DNS pÃºblicos validados con herramientas de alta velocidad (`puredns`, `massdns`, `dnsx`) para resolver millones de nombres por minuto.

---

## ðŸ“š Referencias TÃ©cnicas

Consulta las permutaciones en:
[dns-permutations.md](file:///C:/Users/logir/.gemini/antigravity-ide/scratch/bug-bounty-skills/skills/bug-bounty-dns-stochastic-bruteforce/references/dns-permutations.md)
