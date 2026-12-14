# Documentación Técnica del Sistema — `<Nombre del Sistema>`

> **Unidad:** Dirección de Tecnologías de la Información y Comunicación (DTIC – USFX)  
> **Fecha de relevamiento:** `<YYYY-MM-DD>`  
> **Repositorio / Rama:** `<nombre_repo>` (`<rama>` @ `<commit_corto>`)

---

## 1. Ficha Técnica General

| Campo | Información |
|---|---|
| **Nombre del sistema** | `<Nombre>` |
| **Propósito / Descripción** | `<Qué problema resuelve y qué procesos institucionales soporta (2-3 líneas)>` |
| **Usuarios / Roles principales** | `<Ej. Estudiantes, Docentes, Administrativos, Administrador>` |
| **Tipo de arquitectura** | `<Ej. Monolito MVC, API REST + SPA, Aplicación PHP tradicional>` |
| **Responsable técnico / funcional** | `[Por completar por el responsable]` |

---

## 2. Stack Tecnológico

- **Lenguaje(s) y versión:** `<Ej. PHP 8.1, JavaScript ES6>`
- **Framework principal:** `<Ej. Laravel 10 / Yii2 / CodeIgniter / Express / Spring Boot>`
- **Base de datos:** `<Ej. PostgreSQL / MySQL / SQL Server / Oracle>`
- **Servidor web / Contenedores:** `<Ej. Apache (.htaccess) / Nginx / IIS / Docker>`
- **Dependencias o librerías clave:** `<Listar solo las principales: ORM, auth, generación PDF/Excel, etc.>`

---

## 3. Arquitectura y Flujo General

```mermaid
flowchart LR
    U["Usuario / Navegador"] --> W["Servidor Web / Frontend"]
    W --> B["Backend / Controladores"]
    B --> DB[("Base de Datos")]
```

*(Ajustar los nodos al flujo real detectado en el código, incluyendo APIs externas o servicios de autenticación si existen.)*

---

## 4. Estructura de Carpetas y Módulos Principales

| Carpeta / Archivo | Responsabilidad |
|---|---|
| `<ruta/>` | `<Descripción breve>` |

### Módulos / Funcionalidades detectadas
- **`<Módulo 1>`:** `<Qué gestiona y en qué controladores/rutas vive>`
- **`<Módulo 2>`:** `<...>`

---

## 5. Modelo de Datos e Integraciones

- **Entidades / Tablas principales:** `<Listar las tablas o modelos centrales detectados>`
- **Integraciones externas / APIs consumidas:** `<Ej. LDAP/Active Directory, servicio de correo SMTP, pasarela QR, APIs internas USFX — o "Ninguna detectada en código">`

---

## 6. Configuración e Instalación Local

### Prerrequisitos
- `<Ej. PHP >= 8.1, Composer, MySQL 8 / Node.js 20>`

### Variables de Entorno Requeridas
> ⚠️ **Solo nombres y propósito (nunca incluir credenciales reales).**

| Variable | Propósito | Ejemplo / Formato |
|---|---|---|
| `DB_HOST` | Servidor de base de datos | `127.0.0.1` |
| `DB_NAME` | Nombre de la base de datos | `nombre_bd` |

### Pasos para levantar en desarrollo
```bash
# 1. Instalar dependencias
<comando real del proyecto>

# 2. Configurar variables de entorno
cp .env.example .env

# 3. Ejecutar migraciones / servidor local (si aplica)
<comando real del proyecto>
```

---

## 7. Despliegue y Operación Básica

- **Punto de entrada web (`DocumentRoot`):** `<Ej. public/ o web/>`
- **Tareas programadas / Jobs / Colas:** `<Cron, queues o "No detectadas">`
- **Ubicación de logs y archivos subidos:** `<Ej. storage/logs/, runtime/logs/, uploads/>`
- **Notas adicionales para mantenimiento:** `[Por completar por el responsable si aplica]`
