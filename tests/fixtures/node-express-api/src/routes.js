const express = require('express');
const { requireAuth, requireRole } = require('./auth.middleware');
const controller = require('./users.controller');

const router = express.Router();

// 1. URL expuesta sin middleware de autenticacion ni rol
router.get('/api/admin/export', controller.exportUsers);

// 2. Rutas autenticadas (el perfil propio usa esquema Zod y query parametrizada)
router.get('/api/users/search', requireAuth, controller.searchUsersVulnerable);
router.put('/api/users/:id', requireAuth, controller.updateUserMassAssignment);
router.patch('/api/me/profile', requireAuth, controller.updateOwnProfileSafe);

module.exports = router;
