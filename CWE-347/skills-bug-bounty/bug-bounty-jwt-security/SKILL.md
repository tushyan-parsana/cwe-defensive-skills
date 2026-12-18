---
name: bug-bounty-jwt-security
cwe: [CWE-347]
description: AuditorÃ­a de seguridad en JSON Web Tokens (JWT). DiagnÃ³stico de omisiÃ³n de firma (alg: none), inyecciÃ³n de claves pÃºblicas (JKU/JWKS), confusiÃ³n de clave simÃ©trica/asimÃ©trica (HMAC vs RSA) y ataques de kid injection.
---

# Skill: JSON Web Token (JWT) Security Assessment

Esta habilidad entrena al agente para analizar la implementaciÃ³n de tokens JWT en aplicaciones web, APIs y microservicios, asegurando que la verificaciÃ³n de firma sea criptogrÃ¡ficamente robusta.

## ðŸ“Œ Estructura del Token JWT
Un token JWT consta de 3 partes codificadas en Base64URL separadas por puntos:
`Header.Payload.Signature`

---

## ðŸ› ï¸ DiagnÃ³stico de Fallos de Firma

### 1. Algoritmo `none` (Unsigned Tokens)
- Modificar el header JSON para establecer `"alg": "none"` o `"alg": "NONE"`.
- Eliminar la tercera secciÃ³n (la firma) dejando el punto final: `eyJhb...eyJ1...`

### 2. ConfusiÃ³n de Algoritmo (RSA to HMAC Attack)
- Si el servidor espera una clave pÃºblica RSA (RS256) para verificar la firma, probar cambiar el header a `"alg": "HS256"` y firmar el token localmente utilizando la clave pÃºblica disponible comercialmente como el secreto simÃ©trico HMAC.

### 3. InyecciÃ³n en Encabezado `jku` / `jwks_uri` / `kid`
- **`jku` Injection**: Apuntar `"jku"` a un servidor remoto controlado por el auditor que sirva una clave pÃºblica falsa.
- **`kid` Injection (Path Traversal / SQLi)**:
  - `"kid": "../../../dev/null"` (si la clave secreta resulta estar vacÃ­a).
  - `"kid": "key' UNION SELECT 'secret'--"`

---

## ðŸ“š Referencias TÃ©cnicas

Consulta los detalles y remediaciÃ³n en:
[jwt-attacks.md](file:///C:/Users/logir/.gemini/antigravity-ide/scratch/bug-bounty-skills/skills/bug-bounty-jwt-security/references/jwt-attacks.md)
