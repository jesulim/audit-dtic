# Referencia Node.js — SQL Injection (pg, mysql2, Sequelize, Prisma, TypeORM, Knex)

## Patrones de Búsqueda Rápida (`rg`)

```bash
# Drivers y ORMs con raw SQL
rg -n "\.query\(|sequelize\.query|queryRawUnsafe|executeRawUnsafe|whereRaw|orderByRaw|createQueryBuilder" --glob "*.{js,ts}"
# Template literals sospechosos con palabras SQL
rg -ni "\`[^\`]*(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY)[^\`]*\$\{" --glob "*.{js,ts}"
```

## Patrones Vulnerables vs. Seguros

### 1. `pg` / `mysql2`
```javascript
// VULNERABLE: template literal directo en query
await pool.query(`SELECT * FROM usuarios WHERE correo = '${req.body.email}'`);

// SEGURO: placeholders posicionales ($1 en pg, ? en mysql2)
await pool.query('SELECT * FROM usuarios WHERE correo = $1', [req.body.email]);
```

### 2. Sequelize
```javascript
// VULNERABLE: interpolación en sequelize.query sin replacements
await sequelize.query(`SELECT * FROM kardex ORDER BY ${req.query.sort}`);

// SEGURO: replacements/bind + allowlist para ORDER BY
const ALLOWED_SORT = new Set(['fecha', 'materia', 'nota']);
const sortCol = ALLOWED_SORT.has(req.query.sort) ? req.query.sort : 'fecha';
await sequelize.query(
  `SELECT * FROM kardex WHERE id_est = :id ORDER BY ${sortCol} ASC`,
  { replacements: { id: req.user.id }, type: QueryTypes.SELECT }
);
```

### 3. Prisma
```typescript
// VULNERABLE: $queryRawUnsafe o $executeRawUnsafe con interpolación
await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${name}'`);

// SEGURO: tagged template literal (Prisma lo parametriza internamente!)
await prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;
```
> **Ojo (Falso positivo común):** ``prisma.$queryRaw`... ${var}` `` (con backticks directos sin paréntesis) es **seguro** porque Prisma convierte `${var}` en parámetro SQL. Solo `$queryRawUnsafe(...)` / `$executeRawUnsafe(...)` o `Prisma.raw(...)` interpolan texto crudo.

### 4. TypeORM y Knex
```typescript
// VULNERABLE en TypeORM:
repo.createQueryBuilder('u').where(`u.role = '${req.query.role}'`);
// SEGURO:
repo.createQueryBuilder('u').where('u.role = :role', { role: req.query.role });

// VULNERABLE en Knex:
knex.raw(`SELECT * FROM logs WHERE actor = '${actor}'`);
// SEGURO:
knex.raw('SELECT * FROM logs WHERE actor = ?', [actor]);
```
