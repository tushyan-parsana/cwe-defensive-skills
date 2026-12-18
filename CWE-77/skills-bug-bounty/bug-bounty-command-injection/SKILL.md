---
name: bug-bounty-command-injection
cwe: [CWE-77]
description: IdentificaciÃ³n y remediaciÃ³n de vulnerabilidades OS Command Injection. Bypass de filtros de espacio, caracteres especiales, concatenadores de shell y blind command injection.
---

# Skill: OS Command Injection Assessment

Esta habilidad capacita al agente para evaluar aplicaciones web que invocan comandos del sistema operativo (`exec`, `system`, `popen`, `child_process`) pasando parÃ¡metros suministrados por los usuarios sin parametrizaciÃ³n.

## ðŸ“Œ Vectores de DiagnÃ³stico

### 1. Separadores y Concatenadores de Shell
`;`, `|`, `||`, `&`, `&&`, `%0a` (Salto de lÃ­nea), `` `command` ``, `$(command)`

### 2. Bypass de Filtros de Espacio
- **Linux**: `$IFS`, `${IFS}`, `<` (redirecciÃ³n de entrada), `%20`, `%09` (Tab).
- Ejemplo: `cat${IFS}/etc/passwd`

### 3. Blind Command Injection (InyecciÃ³n Ciega)
- Provocar demoras de tiempo: `; sleep 10`
- Confirmar vÃ­a peticiones DNS Out-of-Band (`ping`, `nslookup`).

---

## ðŸ“š Referencias TÃ©cnicas

Consulta los detalles y remediaciÃ³n en:
[cmd-injection-bypasses.md](file:///C:/Users/logir/.gemini/antigravity-ide/scratch/bug-bounty-skills/skills/bug-bounty-command-injection/references/cmd-injection-bypasses.md)
