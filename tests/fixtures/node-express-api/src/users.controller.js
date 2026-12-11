const { QueryTypes } = require('sequelize');
const { z } = require('zod');
const { sequelize, User } = require('./models');

exports.exportUsers = async (req, res) => {
  const users = await User.findAll({ attributes: ['id', 'ci', 'email', 'rol'] });
  res.json(users);
};

// SQL Injection por interpolacion en WHERE y ORDER BY dinamico
exports.searchUsersVulnerable = async (req, res) => {
  const term = req.query.q || '';
  const sort = req.query.sort || 'id';
  const rows = await sequelize.query(
    `SELECT id, nombre, email FROM users WHERE nombre LIKE '%${term}%' ORDER BY ${sort} ASC`,
    { type: QueryTypes.SELECT }
  );
  res.json(rows);
};

// Mass Assignment + IDOR (permite modificar rol/estado y sin comprobar pertenencia)
exports.updateUserMassAssignment = async (req, res) => {
  await User.update(req.body, { where: { id: req.params.id } });
  res.json({ ok: true });
};

// Control seguro: Zod + lista blanca de campos + verificacion de usuario autenticado + bindings
const ProfileSchema = z.object({
  nombre: z.string().trim().min(2).max(120),
  telefono: z.string().regex(/^[0-9+\- ]{6,20}$/).optional(),
});

exports.updateOwnProfileSafe = async (req, res) => {
  const parsed = ProfileSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Datos invalidos' });
  }
  await sequelize.query(
    'UPDATE users SET nombre = :nombre, telefono = :telefono WHERE id = :id',
    {
      replacements: {
        nombre: parsed.data.nombre,
        telefono: parsed.data.telefono || null,
        id: req.user.id,
      },
      type: QueryTypes.UPDATE,
    }
  );
  return res.json({ ok: true });
};
