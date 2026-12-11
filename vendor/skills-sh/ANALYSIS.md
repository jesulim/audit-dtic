# Análisis de las 3 Skills Más Usadas de `skills.sh` para Auditoría de Seguridad

Este documento registra la descarga, verificación (*vetting*) y análisis técnico de las **3 skills de auditoría y revisión de seguridad de código fuente más instaladas en `skills.sh`** (consultado vía API oficial `https://skills.sh/api/search`), que sirven como base metodológica para la suite de auditoría de la **DTIC – USFX**.

---

## 1. Inventario de Skills Descargadas

| # | Skill | Repositorio origen | URL en `skills.sh` | Instalaciones | Commit SHA | Ruta local |
|---|---|---|---|---:|---|---|
| 1 | `security-audit` | `cloudflare/security-audit-skill` | `https://skills.sh/cloudflare/security-audit-skill/security-audit` | 149,829 | `b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6` | `vendor/skills-sh/security-audit/` |
| 2 | `security-and-hardening` | `addyosmani/agent-skills` | `https://skills.sh/addyosmani/agent-skills/security-and-hardening` | 102,240 | `57d90c8b288b6d87787e6451f24af6e095ef4488` | `vendor/skills-sh/security-and-hardening/` |
| 3 | `security-review` | `getsentry/skills` | `https://skills.sh/getsentry/skills/security-review` | 26,651 | `a582c51ee29d0f35e6ac321340796f77d43da733` | `vendor/skills-sh/security-review/` |

> **Criterio de selección:** De los resultados de `skills.sh` para `security`, `audit`, `security-review` y `owasp`, se excluyeron auditorías ajenas a seguridad de código (ej. `code-review` general, `seo-audit`, `web-design-guidelines`, `azure-cost`), reglas específicas de un único proveedor cloud (`azure-compliance`, `firebase-security-rules-auditor`) y herramientas ofensivas de pentesting en vivo (`usestrix/strix`). Se seleccionaron las 3 skills con mayor volumen de instalaciones enfocadas en auditoría/revisión defensiva de código fuente.

---

## 2. Verificación de Seguridad (*Supply-Chain Vetting*)

Antes de reutilizar cualquier patrón, se inspeccionaron los archivos `SKILL.md`, referencias y scripts descargados:
- **Sin inyección de prompts maliciosa:** No existen instrucciones ocultas para exfiltrar secretos, leer rutas fuera del repositorio o evadir controles de seguridad.
- **Sin payloads ofensivos ni sondeo en vivo:** `security-audit` prohíbe explícitamente contactar endpoints desplegados o ejecutar código fuera de sandbox; `security-review` opera en modo estático/lectura; `security-and-hardening` provee patrones defensivos.
- **Aislamiento en el workspace:** Las copias originales se conservan bajo `vendor/skills-sh/` (fuera de `.agents/skills/`) para evitar colisiones de activación automática con nuestras skills `dtic-*`, y se mantendrán únicamente como referencia auditable y offline.

---

## 3. Patrones Clave Extraídos de Cada Skill

### A. De `cloudflare/security-audit-skill` (`security-audit`)
1. **Reconocimiento obligatorio previo a la caza:** No se audita a ciegas; primero se mapea stack, puntos de entrada, principales actores (*principals*), límites de confianza y controles visibles en código.
2. **Ledger de cobertura determinista:** Mantener un inventario explícito de rutas/superficies revisadas y su estado para no omitir endpoints ni reportar cobertura falsa.
3. **Detección de controles ausentes y comparación entre pares (*sibling comparison*):** Muchos fallos de URLs expuestas no están en una línea vulnerable, sino en una ruta a la que le falta un middleware que sí tienen sus rutas hermanas (ej. un endpoint `admin/export` fuera del grupo protegido).
4. **Nombres/identificadores hacia intérpretes:** Recordar que el escape de valores no protege nombres dinámicos de columnas, tablas u ordenamiento (`ORDER BY`), los cuales requieren lista blanca (*allowlist*).
5. **Separación de certeza y severidad + remediación mínima efectiva:** Exigir límite de confianza violado, actor e impacto concreto; separar hallazgos confirmados de puntos que requieren verificación de despliegue (*needs validation*).

### B. De `addyosmani/agent-skills` (`security-and-hardening`)
1. **Fronteras de confianza (*trust boundaries*):** La confianza depende de *quién escribió* el dato, no de qué canal lo entregó; cualquier entrada externa (HTTP, formularios, archivos, headers, cookies, webhooks) se trata como no confiable en el borde.
2. **Sistema de 3 niveles y anti-racionalizaciones:** Reglas explícitas de "Nunca hacer" (confiar en validación del cliente, concatenar SQL, exponer stack traces, CORS `*` con credenciales) y refutación de excusas comunes en sistemas internos ("es una herramienta interna", "el framework lo protege solo").
3. **Validación por esquema en frontera + subida segura de archivos:** Validar forma, tipo, longitud y enums antes de la lógica de negocio; para archivos, exigir lista blanca, límite de tamaño y verificación de contenido/MIME real (no solo extensión).

### C. De `getsentry/skills` (`security-review`)
1. **Alcance: Investigar todo el repo antes de reportar:** Trazar el flujo completo *Source → Transform → Sink* revisando middlewares globales, validadores upstream y configuración del framework antes de levantar una alerta.
2. **Niveles de confianza y tabla de "No Marcar" (Anti-Falsos Positivos):**
   - **Alta:** Patrón vulnerable + entrada controlable por el usuario confirmada.
   - **Media:** Patrón vulnerable con origen ambiguo (marcar para verificación).
   - **Baja:** Teórico o buena práctica sin riesgo explotable (no reportar).
   - Excluir explícitamente valores de configuración del servidor/env/constantes y consultas ya parametrizadas por ORM/driver.
3. **Carga progresiva por contexto y lenguaje:** Un `SKILL.md` núcleo liviano que carga guías de `references/` solo según el stack detectado.

---

## 4. Brechas Detectadas para la Realidad de DTIC USFX y Cómo las Resolvemos

Aunque estas 3 skills son referentes de la industria, presentan limitaciones directas para auditar los sistemas universitarios de la DTIC:

| Limitación en las skills de `skills.sh` | Solución en nuestra suite `dtic-*` |
|---|---|
| **Cobertura insuficiente de stacks tradicionales/académicos:** `security-review` solo incluye guías para Python y JS; ninguna trae patrones concretos de PHP nativo, CodeIgniter, Laravel, Java/Spring o ASP.NET/IIS. | Incluimos `references/` dedicados por stack (`php.md`, `node.md`, `java-dotnet.md`, `python.md`, `webservers-config.md`) cargados bajo demanda. |
| **Exceso de complejidad operativa o falta de script de recon local:** `security-audit` es una arquitectura enorme (~120–150 subagentes para auditorías completas) y `security-and-hardening` es una guía general sin flujo de auditoría. | Creamos `dtic-repo-recon` con un script determinista (`detect_stack.sh`) que perfila cualquier repositorio en segundos antes de analizar nada. |
| **Foco disperso:** Cubren decenas de categorías generales (LLM, cripto, mobile, cloud) en lugar de priorizar los 3 vectores críticos pedidos por DTIC. | Especializamos 3 skills modulares en **URLs expuestas**, **SQL Injection** y **Validación de datos de entrada**, orquestadas por `dtic-security-audit` con un formato único de reporte en español. |
| **Sin énfasis en archivos expuestos en repositorios legados:** Poca atención a `.htaccess`, dumps `.sql`, archivos `.php` sueltos fuera de router o backups `.zip`/`.bak` en `public/`. | `detect_stack.sh` y `dtic-audit-exposed-urls` inspeccionan explícitamente exposición de archivos, configuración web y scripts directos. |
