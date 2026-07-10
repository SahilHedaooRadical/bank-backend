const express = require('express');
const router = express.Router();
const { addUser, getUsers, deleteUser, updateUser, updateDialCode, restoreUser, getDeletedUsers, getAccessTokenByUserId, bulkDeleteUsers } = require('../controllers/userController');

// ✅ Most specific routes FIRST
router.post('/bulk-delete', bulkDeleteUsers);
router.get('/deleted', getDeletedUsers);
router.get('/access-token', getAccessTokenByUserId);

// ✅ Then parameterized routes
router.put('/restore/:id', restoreUser);
router.put('/updateDialCode', updateDialCode);
router.delete('/:id', deleteUser);  // ← Changed from :userId to :id
router.put('/:id', updateUser);

// ✅ Generic routes last
router.post('/', addUser);
router.get('/', getUsers);

module.exports = router;