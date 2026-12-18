---
name: bug-bounty-xss
cwe: [CWE-79]
description: DetecciÃ³n, explotaciÃ³n y bypass de filtros para vulnerabilidades Cross-Site Scripting (XSS Reflejado, Almacenado, DOM, XSSI, HTML Injection). Incluye referencias a write-ups cÃ©lebres de Google, Uber, Yahoo y Facebook.
---

# Skill: Cross-Site Scripting (XSS) & Front-End Injection Attacks

Esta habilidad instruye al agente en el anÃ¡lisis exhaustivo de vulnerabilidades XSS (Reflected, Stored, DOM-based, XSSI), evasiÃ³n de filtros (WAF, CSP, JSON encoding), sondeo contextual mediante canarios y verificaciÃ³n en navegador real con Playwright para eliminar falsos positivos.

---

## ðŸ”¬ MetodologÃ­a de DetecciÃ³n en 3 Pasos (Zero False-Positive)

### 1. Sondeo Canario & Matriz de Caracteres Especiales
Antes de enviar un payload ruidoso que alerte al WAF, inyectar un token canario Ãºnico y evaluar cuÃ¡les de los siguientes caracteres son reflejados sin escapar:
```text
'  "  <  >  /  ;  (  )  {  }  =  `
```
* Si `< >` estÃ¡n filtrados pero `' "` y `( )` pasan: Enfocar en **InyecciÃ³n en Atributos** o **Contexto JavaScript**.
* Si todos los delimitadores HTML pasan: Proceder con inyecciÃ³n directa en el cuerpo del documento.

### 2. ClasificaciÃ³n SintÃ¡ctica del Contexto
* **HTML Body**: `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`.
* **Atributos HTML**: `" onfocus="alert(1)" autofocus="`, `javascript:alert(1)`.
* **Bloques JavaScript (`<script>`)**: `'-alert(1)-'`, `";alert(1);//`, `</script><svg onload=alert(1)>`.
* **Fragmentos Hash en SPAs (React/Vue/Angular)**: InyecciÃ³n en `location.hash` / routers del lado del cliente (`#payload`).

### 3. VerificaciÃ³n Real con Motor Headless (Playwright / XSSRush)
No considerar un XSS confirmado Ãºnicamente por coincidencia de texto en la respuesta HTTP:
* Ejecutar en navegador real y escuchar el evento de diÃ¡logo:
  ```python
  page.on("dialog", lambda dialog: dialog.accept())
  ```
* Utilizar la herramienta nativa integrada en el repositorio:
  ```bash
  xssrush.cmd -u "https://target.com/page?id=test" --scan all
  ```

---

## ðŸ› ï¸ ElevaciÃ³n de Impacto (EscalaciÃ³n)

1. **Self-XSS a Stored XSS**:
   - Combinar con CSRF para inyectar el payload en el perfil de la vÃ­ctima.
   - Combinar con OAuth / Login CSRF o Clickjacking.
2. **Bypass de CSP (Content Security Policy)**:
   - Abusar de endpoints JSONP en dominios permitidos (Google, Yahoo, etc.).
   - Utilizar Polyglots e inyecciÃ³n de Gadgets JS.

---

## ðŸ“š Write-ups de Referencia Real (`ngalongc/bug-bounty-reference`)

Consulta la base de datos de casos reales expuesta en:
[xss-vectors-and-writeups.md](references/xss-vectors-and-writeups.md)
