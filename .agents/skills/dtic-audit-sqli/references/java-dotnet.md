# Referencia Java / .NET — SQL Injection (JDBC, JPA, MyBatis, SqlCommand, EF Core, Dapper)

## Patrones de Búsqueda Rápida (`rg`)

```bash
# Java (JDBC, JPA, Spring JdbcTemplate, MyBatis)
rg -n "createStatement|executeQuery\(|executeUpdate\(|createNativeQuery|jdbcTemplate\.(query|update|execute)|@Query\(" --glob "*.{java,kt}"
rg -n '\$\{[^}]+\}' --glob "*Mapper*.xml" --glob "*.java"

# .NET (ADO.NET, EF Core, Dapper)
rg -n "SqlCommand|FromSqlRaw|ExecuteSqlRaw|SqlQueryRaw|\.Query(Async)?\(|\.Execute(Async)?\(" --glob "*.cs"
```

## Patrones Vulnerables vs. Seguros

### 1. Java — JDBC / `JdbcTemplate` / JPA / MyBatis
```java
// VULNERABLE: Statement concatenado
Statement st = conn.createStatement();
ResultSet rs = st.executeQuery("SELECT * FROM alumnos WHERE ru = '" + ru + "'");

// SEGURO: PreparedStatement
PreparedStatement ps = conn.prepareStatement("SELECT * FROM alumnos WHERE ru = ?");
ps.setString(1, ru);
```
- **JPA (`EntityManager.createNativeQuery` / JPQL `createQuery`):** concatenar variables en el string JPQL o SQL nativo es vulnerable; usar parámetros nombrados `.setParameter("ru", ru)`.
- **MyBatis (`*Mapper.xml` / `@Select`):** `${param}` realiza **sustitución directa de texto (vulnerable)**; `#{param}` genera un **placeholder parametrizado (seguro)**. Revisar `${...}` especialmente en `ORDER BY`.

### 2. .NET — ADO.NET / Entity Framework Core / Dapper
```csharp
// VULNERABLE: SqlCommand con interpolación o concatenación
var cmd = new SqlCommand($"SELECT * FROM Tramites WHERE Codigo = '{codigo}'", conn);

// SEGURO: SqlParameter
var cmd = new SqlCommand("SELECT * FROM Tramites WHERE Codigo = @codigo", conn);
cmd.Parameters.Add("@codigo", SqlDbType.VarChar, 50).Value = codigo;
```
- **EF Core:**
  - `context.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'")` → **VULNERABLE** (pasa `string` ya interpolado).
  - `context.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = {0}", name)` → **SEGURO** (usa parámetro).
  - `context.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}")` → **SEGURO** (usa `FormattableString` parametrizado).
- **Dapper:** `conn.Query<T>($"... WHERE id = '{id}'")` es **VULNERABLE**; `conn.Query<T>("... WHERE id = @Id", new { Id = id })` es **SEGURO**.
