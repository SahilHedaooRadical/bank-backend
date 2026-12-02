const db = require('../models/db');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const dotenv = require("dotenv");
const { OAuth2Client } = require('google-auth-library');
const crypto = require('crypto');
const { sendWelcomeEmail } = require('../services/welcomeEmail');
const { sendEmailVerificationCode } = require('../services/emailVerification');
const { sendPasswordResetCode } = require('../services/passwordResetEmail');

dotenv.config();

const googleClient = new OAuth2Client(process.env.GOOGLE_WEB_CLIENT_ID);

function query(sql, values, executor = db) {
  return new Promise((resolve, reject) => {
    executor.query(sql, values, (error, result) => {
      if (error) return reject(error);
      return resolve(result);
    });
  });
}

function getConnection() {
  return new Promise((resolve, reject) => {
    db.getConnection((error, connection) => {
      if (error) return reject(error);
      return resolve(connection);
    });
  });
}

function hashEmailVerificationCode(email, code) {
  return crypto
    .createHmac('sha256', process.env.JWT_SECRET)
    .update(`${email}:${code}`)
    .digest('hex');
}

function hashPasswordResetCode(email, code) {
  return crypto
    .createHmac('sha256', process.env.JWT_SECRET)
    .update(`${email}:password-reset:${code}`)
    .digest('hex');
}

function hashBankEmailVerificationCode(bankId, email, code) {
  return crypto
    .createHmac('sha256', process.env.JWT_SECRET)
    .update(`${bankId}:${email}:profile-verification:${code}`)
    .digest('hex');
}

function getAuthenticatedBankId(req, res) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    res.status(401).json({ message: 'Token missing' });
    return null;
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    return decoded.bankId;
  } catch (error) {
    res.status(403).json({ message: 'Invalid token' });
    return null;
  }
}

function generateAcronym(name) {
  return name
    .split(' ')
    .map(word => word[0].toUpperCase())
    .join('');
}

exports.sendEmailVerificationCode = async (req, res) => {
  const { email: rawEmail, firstName: rawFirstName } = req.body || {};
  const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ message: 'Enter a valid email address' });
  }
  if (!process.env.JWT_SECRET) {
    return res.status(500).json({ message: 'Email verification is not configured on the server' });
  }

  try {
    const existingBanks = await query('SELECT id FROM banks WHERE email = ? LIMIT 1', [email]);
    if (existingBanks.length > 0) {
      return res.status(409).json({ message: 'Email already registered' });
    }

    const previousCodes = await query(
      'SELECT TIMESTAMPDIFF(SECOND, last_sent_at, NOW()) AS seconds_since_last_send FROM email_verifications WHERE email = ?',
      [email],
    );
    if (previousCodes.length > 0 && previousCodes[0].seconds_since_last_send < 60) {
      return res.status(429).json({ message: 'Please wait one minute before requesting another code' });
    }

    const code = crypto.randomInt(100000, 1000000).toString();
    const codeHash = hashEmailVerificationCode(email, code);
    const firstName = typeof rawFirstName === 'string' && rawFirstName.trim()
      ? rawFirstName.trim()
      : email.split('@')[0];

    await query(
      `INSERT INTO email_verifications
        (email, code_hash, expires_at, attempts, last_sent_at, verified_at)
       VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 10 MINUTE), 0, NOW(), NULL)
       ON DUPLICATE KEY UPDATE
        code_hash = VALUES(code_hash),
        expires_at = VALUES(expires_at),
        attempts = 0,
        last_sent_at = NOW(),
        verified_at = NULL`,
      [email, codeHash],
    );

    try {
      await sendEmailVerificationCode({ email, firstName, code });
    } catch (emailError) {
      await query('DELETE FROM email_verifications WHERE email = ? AND code_hash = ?', [email, codeHash]);
      console.error('Could not send email verification code:', emailError);
      return res.status(502).json({ message: 'Could not send the verification email. Please try again later.' });
    }

    return res.status(200).json({ message: 'Verification code sent. It expires in 10 minutes.' });
  } catch (error) {
    console.error('Email verification request failed:', error);
    return res.status(500).json({ message: 'Could not start email verification' });
  }
};

exports.verifyEmailVerificationCode = async (req, res) => {
  const { email: rawEmail, code } = req.body || {};
  const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || typeof code !== 'string' || !/^\d{6}$/.test(code)) {
    return res.status(400).json({ message: 'Enter a valid email and 6-digit code' });
  }
  if (!process.env.JWT_SECRET) {
    return res.status(500).json({ message: 'Email verification is not configured on the server' });
  }

  try {
    const rows = await query(
      `SELECT code_hash, attempts, verified_at, expires_at > NOW() AS is_valid
       FROM email_verifications WHERE email = ?`,
      [email],
    );
    if (rows.length === 0 || !rows[0].is_valid) {
      return res.status(400).json({ message: 'Code expired or not found. Request a new code.' });
    }
    if (rows[0].attempts >= 5) {
      return res.status(429).json({ message: 'Too many incorrect attempts. Request a new code.' });
    }
    if (rows[0].verified_at) {
      return res.status(200).json({ verified: true, message: 'Email verified successfully' });
    }

    const expectedHash = Buffer.from(rows[0].code_hash, 'hex');
    const submittedHash = Buffer.from(hashEmailVerificationCode(email, code), 'hex');
    if (!crypto.timingSafeEqual(expectedHash, submittedHash)) {
      await query(
        'UPDATE email_verifications SET attempts = attempts + 1 WHERE email = ? AND verified_at IS NULL AND attempts < 5',
        [email],
      );
      return res.status(400).json({ message: 'Incorrect verification code' });
    }

    const result = await query(
      `UPDATE email_verifications SET verified_at = NOW()
       WHERE email = ? AND verified_at IS NULL AND expires_at > NOW() AND attempts < 5`,
      [email],
    );
    if (result.affectedRows !== 1) {
      return res.status(400).json({ message: 'Code expired. Request a new code.' });
    }

    return res.status(200).json({ verified: true, message: 'Email verified successfully' });
  } catch (error) {
    console.error('Email verification failed:', error);
    return res.status(500).json({ message: 'Could not verify the email code' });
  }
};

exports.sendBankProfileEmailVerificationCode = async (req, res) => {
  const bankId = getAuthenticatedBankId(req, res);
  if (!bankId) return;
  if (!process.env.JWT_SECRET) {
    return res.status(500).json({ message: 'Email verification is not configured on the server' });
  }

  try {
    const banks = await query(
      'SELECT id, name, email, auth_provider, email_verified FROM banks WHERE id = ? LIMIT 1',
      [bankId],
    );
    if (banks.length === 0) return res.status(404).json({ message: 'Bank profile not found' });

    const bank = banks[0];
    if (bank.auth_provider !== 'manual') {
      return res.status(403).json({ message: 'Email verification is not required for Google accounts' });
    }
    const currentEmail = String(bank.email || '').trim().toLowerCase();
    const requestedEmail = typeof req.body?.email === 'string'
      ? req.body.email.trim().toLowerCase()
      : currentEmail;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(requestedEmail)) {
      return res.status(400).json({ message: 'Enter a valid email address' });
    }

    const isEmailChange = requestedEmail !== currentEmail;
    if (!isEmailChange && Number(bank.email_verified) === 1) {
      return res.status(200).json({ verified: true, message: 'Email is already verified' });
    }
    if (isEmailChange) {
      const existingBanks = await query('SELECT id FROM banks WHERE email = ? AND id != ? LIMIT 1', [requestedEmail, bankId]);
      if (existingBanks.length > 0) {
        return res.status(409).json({ message: 'This email address is already linked to another account' });
      }
    }

    const previousCodes = await query(
      `SELECT email, TIMESTAMPDIFF(SECOND, last_sent_at, NOW()) AS seconds_since_last_send,
              expires_at > NOW() AS is_valid
       FROM bank_email_verifications WHERE bank_id = ?`,
      [bankId],
    );
    if (previousCodes.length > 0 && previousCodes[0].seconds_since_last_send < 60) {
      const hasActiveCode = previousCodes[0].email === requestedEmail && previousCodes[0].is_valid;
      return res.status(429).json({
        codeSent: Boolean(hasActiveCode),
        message: 'Please wait one minute before requesting another code',
      });
    }

    const code = crypto.randomInt(100000, 1000000).toString();
    const codeHash = hashBankEmailVerificationCode(bankId, requestedEmail, code);
    const firstName = String(bank.name || '').trim() || requestedEmail.split('@')[0];

    await query(
      `INSERT INTO bank_email_verifications
        (bank_id, email, code_hash, expires_at, attempts, last_sent_at, verified_at)
       VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL 10 MINUTE), 0, NOW(), NULL)
       ON DUPLICATE KEY UPDATE
        email = VALUES(email),
        code_hash = VALUES(code_hash),
        expires_at = VALUES(expires_at),
        attempts = 0,
        last_sent_at = NOW(),
        verified_at = NULL`,
      [bankId, requestedEmail, codeHash],
    );

    try {
      await sendEmailVerificationCode({ email: requestedEmail, firstName, code });
    } catch (emailError) {
      await query('DELETE FROM bank_email_verifications WHERE bank_id = ? AND code_hash = ?', [bankId, codeHash]);
      console.error('Could not send bank profile verification code:', emailError);
      return res.status(502).json({ message: 'Could not send the verification code. Please try again later.' });
    }

    return res.status(200).json({
      codeSent: true,
      email: requestedEmail,
      message: 'Verification code sent. It expires in 10 minutes.',
    });
  } catch (error) {
    console.error('Bank profile email verification request failed:', error);
    return res.status(500).json({ message: 'Could not start email verification' });
  }
};

exports.verifyBankProfileEmail = async (req, res) => {
  const bankId = getAuthenticatedBankId(req, res);
  if (!bankId) return;
  const { code, email: rawEmail } = req.body || {};
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) {
    return res.status(400).json({ message: 'Enter the 6-digit verification code' });
  }
  if (!process.env.JWT_SECRET) {
    return res.status(500).json({ message: 'Email verification is not configured on the server' });
  }

  try {
    const banks = await query(
      'SELECT id, email, auth_provider, email_verified FROM banks WHERE id = ? LIMIT 1',
      [bankId],
    );
    if (banks.length === 0) return res.status(404).json({ message: 'Bank profile not found' });

    const bank = banks[0];
    if (bank.auth_provider !== 'manual') {
      return res.status(403).json({ message: 'Email verification is not required for Google accounts' });
    }
    const currentEmail = String(bank.email || '').trim().toLowerCase();
    const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : currentEmail;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ message: 'Enter a valid email address' });
    }
    const isEmailChange = email !== currentEmail;
    if (!isEmailChange && Number(bank.email_verified) === 1) {
      return res.status(200).json({ verified: true, message: 'Email verified successfully' });
    }
    if (isEmailChange) {
      const existingBanks = await query('SELECT id FROM banks WHERE email = ? AND id != ? LIMIT 1', [email, bankId]);
      if (existingBanks.length > 0) {
        return res.status(409).json({ message: 'This email address is already linked to another account' });
      }
    }

    const rows = await query(
      `SELECT email, code_hash, attempts, verified_at, expires_at > NOW() AS is_valid
       FROM bank_email_verifications WHERE bank_id = ?`,
      [bankId],
    );
    if (rows.length === 0 || rows[0].email !== email || !rows[0].is_valid) {
      return res.status(400).json({ message: 'Code expired or not found. Request a new code.' });
    }
    if (rows[0].attempts >= 5) {
      return res.status(429).json({ message: 'Too many incorrect attempts. Request a new code.' });
    }
    if (rows[0].verified_at) {
      return res.status(200).json({ verified: true, message: 'Email verified successfully' });
    }

    const expectedHash = Buffer.from(rows[0].code_hash, 'hex');
    const submittedHash = Buffer.from(hashBankEmailVerificationCode(bankId, email, code), 'hex');
    if (!crypto.timingSafeEqual(expectedHash, submittedHash)) {
      await query(
        'UPDATE bank_email_verifications SET attempts = attempts + 1 WHERE bank_id = ? AND attempts < 5',
        [bankId],
      );
      return res.status(400).json({ message: 'Incorrect verification code' });
    }

    if (isEmailChange) {
      const verifiedCode = await query(
        `UPDATE bank_email_verifications SET verified_at = NOW()
         WHERE bank_id = ? AND email = ? AND expires_at > NOW() AND attempts < 5`,
        [bankId, email],
      );
      if (verifiedCode.affectedRows !== 1) {
        return res.status(400).json({ message: 'Code expired. Request a new code.' });
      }
      return res.status(200).json({ verified: true, emailChange: true, message: 'New email verified successfully' });
    }

    const result = await query(
      `UPDATE banks SET email_verified = 1
       WHERE id = ? AND email = ? AND auth_provider = 'manual' AND email_verified = 0`,
      [bankId, email],
    );
    if (result.affectedRows !== 1) {
      return res.status(409).json({ message: 'Email could not be verified. Refresh the profile and try again.' });
    }

    await query('DELETE FROM bank_email_verifications WHERE bank_id = ?', [bankId]);
    return res.status(200).json({ verified: true, message: 'Email verified successfully' });
  } catch (error) {
    console.error('Bank profile email verification failed:', error);
    return res.status(500).json({ message: 'Could not verify the email code' });
  }
};

exports.sendPasswordResetCode = async (req, res) => {
  const { email: rawEmail } = req.body || {};
  const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ message: 'Enter a valid email address' });
  }
  if (!process.env.JWT_SECRET) {
    return res.status(500).json({ message: 'Password reset is not configured on the server' });
  }

  try {
    const banks = await query('SELECT name FROM banks WHERE email = ? LIMIT 1', [email]);
    if (banks.length === 0) {
      return res.status(404).json({
        codeSent: false,
        message: 'This email is not registered. Enter the email linked to your bank account.',
      });
    }

    const previousCodes = await query(
      'SELECT TIMESTAMPDIFF(SECOND, last_sent_at, NOW()) AS seconds_since_last_send FROM password_reset_codes WHERE email = ?',
      [email],
    );
    if (previousCodes.length > 0 && previousCodes[0].seconds_since_last_send < 60) {
      return res.status(429).json({
        codeSent: false,
        message: 'A reset code was sent recently. Please wait one minute before requesting another.',
      });
    }

    const code = crypto.randomInt(100000, 1000000).toString();
    const codeHash = hashPasswordResetCode(email, code);
    const firstName = String(banks[0].name || '').trim() || email.split('@')[0];

    await query(
      `INSERT INTO password_reset_codes
        (email, code_hash, expires_at, attempts, last_sent_at, verified_at)
       VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 10 MINUTE), 0, NOW(), NULL)
       ON DUPLICATE KEY UPDATE
        code_hash = VALUES(code_hash),
        expires_at = VALUES(expires_at),
        attempts = 0,
        last_sent_at = NOW(),
        verified_at = NULL`,
      [email, codeHash],
    );

    try {
      await sendPasswordResetCode({ email, firstName, code });
    } catch (emailError) {
      await query('DELETE FROM password_reset_codes WHERE email = ? AND code_hash = ?', [email, codeHash]);
      console.error('Could not send password reset code:', emailError);
      return res.status(502).json({
        codeSent: false,
        message: 'Could not send the reset code right now. Please try again later.',
      });
    }

    return res.status(200).json({
      codeSent: true,
      message: 'Reset code sent to your registered email. It expires in 10 minutes.',
    });
  } catch (error) {
    console.error('Password reset request failed:', error);
    return res.status(500).json({ message: 'Could not start password reset' });
  }
};

exports.verifyPasswordResetCode = async (req, res) => {
  const { email: rawEmail, code } = req.body || {};
  const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';
  const invalidCodeMessage = 'The code is invalid or expired. Request a new code and try again.';

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || typeof code !== 'string' || !/^\d{6}$/.test(code)) {
    return res.status(400).json({ message: invalidCodeMessage });
  }
  if (!process.env.JWT_SECRET) {
    return res.status(500).json({ message: 'Password reset is not configured on the server' });
  }

  try {
    const rows = await query(
      `SELECT code_hash, attempts, verified_at, expires_at > NOW() AS is_valid
       FROM password_reset_codes WHERE email = ?`,
      [email],
    );
    if (rows.length === 0 || !rows[0].is_valid || rows[0].attempts >= 5) {
      return res.status(400).json({ message: invalidCodeMessage });
    }
    if (rows[0].verified_at) {
      return res.status(200).json({ verified: true, message: 'Code verified' });
    }

    const expectedHash = Buffer.from(rows[0].code_hash, 'hex');
    const submittedHash = Buffer.from(hashPasswordResetCode(email, code), 'hex');
    if (!crypto.timingSafeEqual(expectedHash, submittedHash)) {
      await query(
        'UPDATE password_reset_codes SET attempts = attempts + 1 WHERE email = ? AND verified_at IS NULL AND attempts < 5',
        [email],
      );
      return res.status(400).json({ message: invalidCodeMessage });
    }

    const result = await query(
      `UPDATE password_reset_codes SET verified_at = NOW()
       WHERE email = ? AND verified_at IS NULL AND expires_at > NOW() AND attempts < 5`,
      [email],
    );
    if (result.affectedRows !== 1) {
      return res.status(400).json({ message: invalidCodeMessage });
    }

    return res.status(200).json({ verified: true, message: 'Code verified' });
  } catch (error) {
    console.error('Password reset code verification failed:', error);
    return res.status(500).json({ message: 'Could not verify the reset code' });
  }
};

exports.resetBankPassword = async (req, res) => {
  const { email: rawEmail, password } = req.body || {};
  const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';
  const invalidResetMessage = 'Verify a valid password reset code before changing the password.';

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ message: 'Enter a valid email address' });
  }
  if (typeof password !== 'string' || password.length < 6 || password.length > 72) {
    return res.status(400).json({ message: 'Password must be 6-72 characters' });
  }

  let connection;
  let transactionStarted = false;
  try {
    const verifiedCodes = await query(
      `SELECT email FROM password_reset_codes
       WHERE email = ? AND verified_at IS NOT NULL
         AND verified_at >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)`,
      [email],
    );
    if (verifiedCodes.length === 0) {
      return res.status(403).json({ message: invalidResetMessage });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    connection = await getConnection();
    await new Promise((resolve, reject) => {
      connection.beginTransaction((error) => (error ? reject(error) : resolve()));
    });
    transactionStarted = true;

    const lockedCodes = await query(
      `SELECT email FROM password_reset_codes
       WHERE email = ? AND verified_at IS NOT NULL
         AND verified_at >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
       FOR UPDATE`,
      [email],
      connection,
    );
    if (lockedCodes.length === 0) {
      await new Promise((resolve, reject) => {
        connection.rollback((error) => (error ? reject(error) : resolve()));
      });
      transactionStarted = false;
      return res.status(403).json({ message: invalidResetMessage });
    }

    const result = await query('UPDATE banks SET password = ? WHERE email = ?', [hashedPassword, email], connection);
    if (result.affectedRows !== 1) {
      await new Promise((resolve, reject) => {
        connection.rollback((error) => (error ? reject(error) : resolve()));
      });
      transactionStarted = false;
      return res.status(404).json({ message: 'Account not found' });
    }

    await query('DELETE FROM password_reset_codes WHERE email = ?', [email], connection);
    await new Promise((resolve, reject) => {
      connection.commit((error) => (error ? reject(error) : resolve()));
    });
    transactionStarted = false;

    return res.status(200).json({ message: 'Password reset successfully' });
  } catch (error) {
    if (connection && transactionStarted) {
      try {
        await new Promise((resolve, reject) => {
          connection.rollback((rollbackError) => (rollbackError ? reject(rollbackError) : resolve()));
        });
      } catch (rollbackError) {
        console.error('Password reset rollback failed:', rollbackError);
      }
    }
    console.error('Password reset failed:', error);
    return res.status(500).json({ message: 'Could not reset the password' });
  } finally {
    if (connection) connection.release();
  }
};

exports.registerBank = async (req, res) => {
  const { name, email: rawEmail, password, country, currency } = req.body || {};
  const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';

  if (typeof name !== 'string' || name.trim() === '') {
    return res.status(400).json({ message: 'Name is required' });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ message: 'Valid email is required' });
  }

  if (!country || typeof country !== 'string' || !country.trim() ||
      !currency || typeof currency !== 'string' || !currency.trim()) {
    return res.status(400).json({ message: 'Country and currency are required' });
  }

  if (typeof password !== 'string' || password.length < 6 || password.length > 72) {
    return res.status(400).json({
      message: 'Password must be 6-72 characters',
    });
  }

  try {
    const existingBanks = await query('SELECT id FROM banks WHERE email = ? LIMIT 1', [email]);
    if (existingBanks.length > 0) {
      return res.status(400).json({ message: 'Email already registered' });
    }

    const verifiedEmails = await query(
      `SELECT email FROM email_verifications
       WHERE email = ? AND verified_at IS NOT NULL`,
      [email],
    );
    if (verifiedEmails.length === 0) {
      return res.status(403).json({ message: 'Verify your email address before creating a bank profile' });
    }

    const cleanName = name.trim();
    const acronym = generateAcronym(cleanName);
    const hashedPassword = await bcrypt.hash(password, 10);
    const result = await query(
      "INSERT INTO banks (name, email, password, acronym, country, currency, email_status, auth_provider, email_verified) VALUES (?, ?, ?, ?, ?, ?, 'pending', 'manual', 1)",
      [cleanName, email, hashedPassword, acronym, country.trim(), currency.trim()],
    );

    try {
      await query('DELETE FROM email_verifications WHERE email = ?', [email]);
    } catch (cleanupError) {
      console.error('Could not remove the consumed email verification:', cleanupError);
    }

    sendWelcomeEmail({ id: result.insertId, name: cleanName, email }).catch((emailError) => {
      console.error('Could not send welcome email:', emailError);
    });
    return res.status(201).json({ message: 'Bank registered successfully', acronym });
  } catch (error) {
    console.error('Bank registration failed:', error);
    return res.status(500).json({ message: 'Could not register the bank profile' });
  }
};

exports.loginBank = (req, res) => {
  const { email, password } = req.body;

  db.query('SELECT * FROM banks WHERE email = ?', [email], async (err, results) => {
    if (err || results.length === 0) return res.status(400).json({ message: 'Invalid credentials' });

    const bank = results[0];

    const match = await bcrypt.compare(password, bank.password);

    if (!match) return res.status(400).json({ message: 'Invalid password' });

    if (bank.email_status === 'pending') {
      sendWelcomeEmail(bank).catch((emailError) => {
        console.error('Could not send welcome email:', emailError);
      });
    }

    const token = jwt.sign({ bankId: bank.id }, process.env.JWT_SECRET, { expiresIn: '1y' });
    return res.status(200).json({ message: 'Login successful', token: token, id: bank.id });
  });
};

exports.GoogleLogin = async (req, res) => {
  const { idToken } = req.body;

  try {
    const ticket = await googleClient.verifyIdToken({
      idToken,
      audience: process.env.GOOGLE_WEB_CLIENT_ID
    });

    const payload = ticket.getPayload();
    const { email, name, picture } = payload;

    db.query('SELECT * FROM banks WHERE email = ?', [email], (err, results) => {
      if (err) return res.status(500).json({ message: 'Database error' });

      if (results.length > 0) {
        const user = results[0];

        db.query(
          "UPDATE banks SET auth_provider = 'google', email_verified = 1 WHERE id = ?",
          [user.id],
          (providerErr) => {
            if (providerErr) {
              console.error('Failed to mark Google account as verified:', providerErr);
              return res.status(500).json({ message: 'Could not update Google account verification status' });
            }

            if (!user.profile_url && picture) {
              db.query('UPDATE banks SET profile_url = ? WHERE id = ?', [picture, user.id], (updateErr) => {
                if (updateErr) console.error("Failed to auto-update profile picture:", updateErr);
              });
            }

            const token = jwt.sign({ bankId: user.id }, process.env.JWT_SECRET, { expiresIn: '1y' });
            if (user.email_status === 'pending') {
              sendWelcomeEmail(user).catch((emailError) => {
                console.error('Could not send welcome email:', emailError);
              });
            }
            return res.status(200).json({
              success: true,
              isNewUser: false,
              token,
              id: user.id
            });
          },
        );
      } else {
        return res.status(200).json({
          success: true,
          isNewUser: true,
          userData: { name, email, profile_url: picture }
        });
      }
    });
  } catch (error) {
    return res.status(401).json({ message: 'Invalid Google token' });
  }
};

exports.RegisterGoogleBank = async (req, res) => {
  const { name, email, bankName, profile_url, country, currency } = req.body;

  if (!bankName || bankName.trim() === '') {
    return res.status(400).json({ message: 'Bank name is required' });
  }

  if (!country || typeof country !== 'string' || !country.trim() ||
      !currency || typeof currency !== 'string' || !currency.trim()) {
    return res.status(400).json({ message: 'Country and currency are required' });
  }

  const tempPassword = Math.random().toString(36).slice(-10);
  const hashedPassword = await bcrypt.hash(tempPassword, 10);
  const acronym = generateAcronym(bankName);

  try {
    db.query(
      "INSERT INTO banks (name, email, password, acronym, profile_url, country, currency, email_status, auth_provider, email_verified) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 'google', 1)",
      [bankName.trim(), email, hashedPassword, acronym, profile_url, country.trim(), currency.trim()],
      (err, result) => {
        console.log("err", err);
        if (err) return res.status(500).json({ error: 'Failed to create account' });

        const newId = result.insertId;
        const token = jwt.sign({ bankId: newId }, process.env.JWT_SECRET, { expiresIn: '1y' });
        sendWelcomeEmail({ id: newId, name: bankName, email }).catch((emailError) => {
          console.error('Could not send welcome email:', emailError);
        });

        return res.status(201).json({
          success: true,
          message: 'Bank registered via Google',
          token,
          id: newId
        });
      }
    );
  } catch (error) {
    console.error('Error during Google registration:', error);
    return res.status(401).json({ message: 'Error during registration' });
  }
};

exports.getProfile = (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token missing' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const bankId = decoded.bankId;

    db.query('SELECT * FROM banks WHERE id = ?', [bankId], (err, results) => {
      if (err) return res.status(500).json({ error: err });
      if (results.length === 0) return res.status(404).json({ error: 'Bank not found' });
      res.status(200).json(results[0]);
    });
  } catch (err) {
    return res.status(403).json({ error: 'Invalid token' });
  }
};

exports.changePassword = (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Token missing' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const bankId = decoded.bankId;
    const { newPassword } = req.body;

    if (!newPassword) {
      return res.status(400).json({ message: 'New password is required' });
    }

    async function updatePass() {
      try {
        const hashedPassword = await bcrypt.hash(newPassword, 10);

        db.query(
          'UPDATE banks SET password = ? WHERE id = ?',
          [hashedPassword, bankId],
          (err, result) => {
            if (err) return res.status(500).json({ message: 'Error updating password' });

            if (result.affectedRows === 0) {
              return res.status(404).json({ message: 'Bank not found' });
            }

            res.json({ message: 'Password updated successfully' });
          }
        );
      } catch (hashErr) {
        res.status(500).json({ message: 'Hashing error' });
      }
    }

    updatePass();
  } catch (err) {
    return res.status(403).json({ message: 'Invalid token' });
  }
};

exports.updateBankAcronym = (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  const { newAcronym, country, currency } = req.body;

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const bankId = decoded.bankId;
    const upperAcronym = newAcronym.toUpperCase();

    db.query(
      'UPDATE banks SET acronym = ?, currency = ?, country = ? WHERE id = ?',
      [upperAcronym, currency, country, bankId],
      (err) => {
        if (err) return res.status(500).json({ error: 'Failed to update bank details' });
        return res.status(200).json({ message: 'Bank details updated successfully' });
      }
    );
  } catch (error) {
    return res.status(403).json({ error: 'Invalid token' });
  }
};

exports.updateProfile = (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Token missing' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const bankId = decoded.bankId;
    const { bankName, email } = req.body;

    if (!bankName || bankName.trim() === '') {
      return res.status(400).json({ message: 'Bank name is required' });
    }

    if (!email || !email.includes('@') || !email.includes('.')) {
      return res.status(400).json({ message: 'Valid email is required' });
    }

    db.query('SELECT * FROM banks WHERE email = ? AND id != ?', [email, bankId], (err, results) => {
      if (err) return res.status(500).json({ error: 'Database error during email check' });

      if (results.length > 0) {
        return res.status(400).json({ message: 'Email is already in use by another account' });
      }

      const newAcronym = generateAcronym(bankName);

      db.query(
        'SELECT email, auth_provider, email_verified FROM banks WHERE id = ?',
        [bankId],
        (profileErr, profileResults) => {
          if (profileErr) return res.status(500).json({ error: 'Could not load the current profile' });
          if (profileResults.length === 0) return res.status(404).json({ message: 'Bank not found' });

          const currentProfile = profileResults[0];
          const normalizedEmail = email.trim().toLowerCase();
          const emailChanged = normalizedEmail !== String(currentProfile.email).trim().toLowerCase();
          if (emailChanged && currentProfile.auth_provider !== 'manual') {
            return res.status(403).json({ message: 'Google account email addresses cannot be changed here' });
          }

          const saveProfile = () => {
            const emailVerified = emailChanged ? 1 : Number(currentProfile.email_verified);
            db.query(
              'UPDATE banks SET name = ?, email = ?, acronym = ?, email_verified = ? WHERE id = ?',
              [bankName.trim(), normalizedEmail, newAcronym, emailVerified, bankId],
              (updateErr, result) => {
                if (updateErr) return res.status(500).json({ error: 'Failed to update profile' });

                if (result.affectedRows === 0) {
                  return res.status(404).json({ message: 'Bank not found' });
                }

                const respondWithSuccess = () => res.status(200).json({
                  message: 'Profile updated successfully',
                  data: {
                    name: bankName.trim(),
                    email: normalizedEmail,
                    acronym: newAcronym,
                    auth_provider: currentProfile.auth_provider,
                    email_verified: emailVerified,
                  }
                });

                if (!emailChanged) return respondWithSuccess();
                db.query('DELETE FROM bank_email_verifications WHERE bank_id = ?', [bankId], (deleteErr) => {
                  if (deleteErr) {
                    console.error('Could not consume the verified email change code:', deleteErr);
                  }
                  return respondWithSuccess();
                });
              },
            );
          };

          if (!emailChanged) return saveProfile();
          db.query(
            `SELECT bank_id FROM bank_email_verifications
             WHERE bank_id = ? AND email = ? AND verified_at IS NOT NULL AND expires_at > NOW()`,
            [bankId, normalizedEmail],
            (verificationErr, verifiedChanges) => {
              if (verificationErr) return res.status(500).json({ message: 'Could not validate the email verification' });
              if (verifiedChanges.length === 0) {
                return res.status(403).json({ message: 'Verify the new email address before updating your profile' });
              }
              return saveProfile();
            },
          );
        },
      );
    });
  } catch (err) {
    return res.status(403).json({ error: 'Invalid token' });
  }
};

exports.deleteUserCompletely = async (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Token missing' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const bankId = decoded.bankId;
    const { userId } = req.params;

    if (!userId) {
      return res.status(400).json({ message: 'User ID is required' });
    }

    db.getConnection((err, connection) => {
      if (err) return res.status(500).json({ error: 'Database connection failed' });

      connection.beginTransaction((transErr) => {
        if (transErr) {
          connection.release();
          return res.status(500).json({ error: 'Transaction start failed' });
        }

        connection.query(
          'DELETE FROM collections WHERE user_id = ? AND bank_id = ?',
          [userId, bankId],
          (collErr) => {
            if (collErr) {
              return connection.rollback(() => {
                connection.release();
                res.status(500).json({ error: 'Failed to delete collections' });
              });
            }

            connection.query(
              'DELETE FROM users WHERE id = ? AND bank_id = ?',
              [userId, bankId],
              (userErr, result) => {
                if (userErr) {
                  return connection.rollback(() => {
                    connection.release();
                    res.status(500).json({ error: 'Failed to delete user' });
                  });
                }

                if (result.affectedRows === 0) {
                  return connection.rollback(() => {
                    connection.release();
                    res.status(404).json({ message: 'User not found or unauthorized' });
                  });
                }

                connection.commit((commitErr) => {
                  if (commitErr) {
                    return connection.rollback(() => {
                      connection.release();
                      res.status(500).json({ error: 'Commit failed' });
                    });
                  }

                  connection.release();
                  return res.status(200).json({
                    message: 'User and all collections deleted permanently'
                  });
                });
              }
            );
          }
        );
      });
    });
  } catch (err) {
    return res.status(403).json({ error: 'Invalid token' });
  }
};

exports.verifyBankPassword = (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Token missing' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const bankId = decoded.bankId;
    const { password } = req.body;

    if (!password) {
      return res.status(400).json({ message: 'Password is required' });
    }

    db.query('SELECT password FROM banks WHERE id = ?', [bankId], async (err, results) => {
      if (err) return res.status(500).json({ message: 'Database error' });
      if (results.length === 0) return res.status(404).json({ message: 'Bank account not found' });

      const bank = results[0];

      const isMatch = await bcrypt.compare(password, bank.password);

      if (!isMatch) {
        return res.status(401).json({ message: 'Incorrect password' });
      }

      return res.status(200).json({
        success: true,
        message: 'Password verified successfully'
      });
    });
  } catch (err) {
    return res.status(403).json({ message: 'Invalid or expired token' });
  }
};

exports.deleteBankProfileCompletely = (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Token missing' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const bankId = decoded.bankId;

    db.getConnection((err, connection) => {
      if (err) return res.status(500).json({ error: 'Database connection failed' });

      connection.beginTransaction((transErr) => {
        if (transErr) {
          connection.release();
          return res.status(500).json({ error: 'Failed to start transaction' });
        }

        connection.query('DELETE FROM collections WHERE bank_id = ?', [bankId], (collErr) => {
          if (collErr) return connection.rollback(() => { connection.release(); res.status(500).json({ error: 'Failed to delete collections' }); });

          connection.query('DELETE FROM users WHERE bank_id = ?', [bankId], (userErr) => {
            if (userErr) return connection.rollback(() => { connection.release(); res.status(500).json({ error: 'Failed to delete users' }); });

            connection.query('DELETE FROM banks WHERE id = ?', [bankId], (bankErr, result) => {
              if (bankErr) return connection.rollback(() => { connection.release(); res.status(500).json({ error: 'Failed to delete bank account' }); });

              connection.commit((commitErr) => {
                if (commitErr) return connection.rollback(() => { connection.release(); res.status(500).json({ error: 'Commit failed' }); });

                connection.release();
                return res.status(200).json({ message: 'Bank account and all associated data deleted successfully' });
              });
            });
          });
        });
      });
    });
  } catch (err) {
    return res.status(403).json({ error: 'Invalid token' });
  }
};

exports.bulkRestoreUsers = async (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Token missing' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const bankId = decoded.bankId;
    const { userIds } = req.body;

    if (!userIds || !Array.isArray(userIds) || userIds.length === 0) {
      return res.status(400).json({ message: 'Invalid userIds array' });
    }

    const placeholders = userIds.map(() => '?').join(',');
    const query = `UPDATE users SET is_deleted = FALSE WHERE id IN (${placeholders}) AND bank_id = ?`;

    db.query(query, [...userIds, bankId], (err, result) => {
      if (err) return res.status(500).json({ error: 'Failed to restore users' });

      if (result.affectedRows === 0) {
        return res.status(404).json({ message: 'No users found to restore' });
      }

      return res.status(200).json({
        message: `${result.affectedRows} user(s) restored successfully`,
        restoredCount: result.affectedRows
      });
    });
  } catch (err) {
    return res.status(403).json({ error: 'Invalid token' });
  }
};

exports.bulkDeleteUsersCompletely = async (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Token missing' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const bankId = decoded.bankId;
    const { userIds } = req.body;

    if (!userIds || !Array.isArray(userIds) || userIds.length === 0) {
      return res.status(400).json({ message: 'Invalid userIds array' });
    }

    db.getConnection((err, connection) => {
      if (err) return res.status(500).json({ error: 'Database connection failed' });

      connection.beginTransaction((transErr) => {
        if (transErr) {
          connection.release();
          return res.status(500).json({ error: 'Transaction start failed' });
        }

        const placeholders = userIds.map(() => '?').join(',');

        connection.query(
          `DELETE FROM collections WHERE user_id IN (${placeholders}) AND bank_id = ?`,
          [...userIds, bankId],
          (collErr) => {
            if (collErr) {
              return connection.rollback(() => {
                connection.release();
                res.status(500).json({ error: 'Failed to delete collections' });
              });
            }

            // Then delete users
            connection.query(
              `DELETE FROM users WHERE id IN (${placeholders}) AND bank_id = ?`,
              [...userIds, bankId],
              (userErr, result) => {
                if (userErr) {
                  return connection.rollback(() => {
                    connection.release();
                    res.status(500).json({ error: 'Failed to delete users' });
                  });
                }

                connection.commit((commitErr) => {
                  if (commitErr) {
                    return connection.rollback(() => {
                      connection.release();
                      res.status(500).json({ error: 'Commit failed' });
                    });
                  }

                  connection.release();
                  return res.status(200).json({
                    message: `${result.affectedRows} user(s) permanently deleted`,
                    deletedCount: result.affectedRows
                  });
                });
              }
            );
          }
        );
      });
    });
  } catch (err) {
    return res.status(403).json({ error: 'Invalid token' });
  }
};