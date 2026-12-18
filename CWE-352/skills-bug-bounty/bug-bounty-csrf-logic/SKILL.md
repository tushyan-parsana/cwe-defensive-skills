---
name: bug-bounty-csrf-logic
cwe: [CWE-352]
description: AuditorÃ­a de Cross-Site Request Forgery (CSRF), condiciones de carrera (Race Conditions), bypasses de lÃ­mites de uso/rate-limiting y fallos de lÃ³gica de negocio en transacciones o compras.
---

# Skill: CSRF, Race Conditions & Business Logic Flaws

Esta habilidad orienta al agente en el anÃ¡lisis de vulnerabilidades donde las garantÃ­as de integridad de la aplicaciÃ³n fallan por falta de verificaciÃ³n de tokens anti-CSRF, por ejecuciones concurrentes no atÃ³micas (Race Conditions) o por fallos lÃ³gicos en flujos de trabajo financieros / de cupones.

## ðŸ“Œ MetodologÃ­a de Pruebas

### 1. Cross-Site Request Forgery (CSRF)
- Verificar si las solicitudes POST/PUT/DELETE sensibles dependen Ãºnicamente de Cookies de SesiÃ³n sin encabezado `SameSite=Strict` ni Tokens anti-CSRF Ãºnicos.
- **Bypasses de Token CSRF**:
  - Eliminar el parÃ¡metro del token por completo.
  - Enviar token vacÃ­o o sustituirlo por el token de otra sesiÃ³n vÃ¡lida.
  - Cambiar el mÃ©todo HTTP de `POST` a `GET`.
  - Probar manipulaciÃ³n de Content-Type a `text/plain` o `application/x-www-form-urlencoded` para evitar peticiones preflight CORS (OPTIONS).

### 2. Race Conditions (Condiciones de Carrera / Concurrencia)
- **Escenarios**:
  - Canje mÃºltiple de un Ãºnico cupÃ³n de descuento promocional.
  - Transferencia doble de saldo o puntos de fidelidad.
  - Votaciones o me gusta duplicados.
  - GeneraciÃ³n de mÃºltiples tarjetas de regalo con una Ãºnica compra.
- **TÃ©cnica Single-Packet Attack**: Enviar decenas de peticiones HTTP en paralelo asegurando que el Ãºltimo byte del paquete TCP viaje simultÃ¡neamente (usando herramientas como Burp Suite Turbo Intruder).

### 3. Business Logic Flaws (Fallos en LÃ³gica de Negocio)
- **Precios negativos o cero**: Modificar `price=-100` o `quantity=-1` en peticiones de carrito de compras.
- **Omitir pasos en workflows**: Saltar el paso de pago llamando directamente a `POST /checkout/confirm` sin pasar por el gateway de pasarela de pago.

---

## ðŸ“š Casos HistÃ³ricos de Referencia (`ngalongc/bug-bounty-reference`)

Consulta detalles de exploits de PayPal y Messenger en:
[logic-race-conditions.md](file:///C:/Users/logir/.gemini/antigravity-ide/scratch/bug-bounty-skills/skills/bug-bounty-csrf-logic/references/logic-race-conditions.md)
