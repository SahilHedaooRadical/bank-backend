const express = require('express');
const router = express.Router();
const {
    registerBank, sendEmailVerificationCode, verifyEmailVerificationCode, sendBankProfileEmailVerificationCode, verifyBankProfileEmail, sendPasswordResetCode, verifyPasswordResetCode, resetBankPassword, loginBank, getProfile, changePassword, updateBankAcronym, GoogleLogin, RegisterGoogleBank, updateProfile, deleteUserCompletely, verifyBankPassword, deleteBankProfileCompletely, bulkRestoreUsers, bulkDeleteUsersCompletely
} = require('../controllers/bankController');

router.get('/profile', getProfile);
router.post('/send-verification-code', sendEmailVerificationCode);
router.post('/verify-email-code', verifyEmailVerificationCode);
router.post('/profile/send-email-verification', sendBankProfileEmailVerificationCode);
router.post('/profile/verify-email', verifyBankProfileEmail);
router.post('/forgot-password/send-code', sendPasswordResetCode);
router.post('/forgot-password/verify-code', verifyPasswordResetCode);
router.post('/forgot-password/reset', resetBankPassword);
router.post('/register', registerBank);
router.post('/login', loginBank);
router.post('/google-login', GoogleLogin);
router.post('/google-register', RegisterGoogleBank);
router.post('/change-password', changePassword);
router.put('/update-acronym', updateBankAcronym);
router.put('/update-profile', updateProfile);
router.delete('/delete-user/:userId', deleteUserCompletely);
router.post('/verify-password', verifyBankPassword);
router.delete('/delete-account', deleteBankProfileCompletely);

router.post('/bulk-restore-users', bulkRestoreUsers);
router.post('/bulk-delete-users', bulkDeleteUsersCompletely);

module.exports = router;