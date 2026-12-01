const db = require('../models/db');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const dotenv = require("dotenv");
const { OAuth2Client } = require('google-auth-library');
const { sendWelcomeEmail } = require('../services/welcomeEmail');

dotenv.config();

const googleClient = new OAuth2Client(process.env.GOOGLE_WEB_CLIENT_ID);

function generateAcronym(name) {
  return name
    .split(' ')
    .map(word => word[0].toUpperCase())
    .join('');
}

exports.registerBank = (req, res) => {
  const { name, email, password } = req.body;

  const passwordRegex = /^[a-zA-Z0-9]{6,10}$/;

  if (!name || name.trim() === '') {
    return res.status(400).json({ message: 'Name is required' });
  }

  if (!email || !email.includes('@') || !email.includes('.')) {
    return res.status(400).json({ message: 'Valid email is required' });
  }

  if (!passwordRegex.test(password)) {
    return res.status(400).json({
      message: 'Password must be 6–10 alphanumeric characters',
    });
  }

  db.query('SELECT * FROM banks WHERE email = ?', [email], async (err, results) => {
    if (err) return res.status(500).json({ error: err });

    if (results.length > 0) {
      return res.status(400).json({ message: 'Email already registered' });
    }

    const acronym = generateAcronym(name); // Generate acronym like 'RG'
    const hashedPassword = await bcrypt.hash(password, 10);

    db.query(
      "INSERT INTO banks (name, email, password, acronym, email_status) VALUES (?, ?, ?, ?, 'pending')",
      [name, email, hashedPassword, acronym],
      (err, result) => {
        if (err) return res.status(500).json({ error: err });
        sendWelcomeEmail({ id: result.insertId, name, email }).catch((emailError) => {
          console.error('Could not send welcome email:', emailError);
        });
        return res.status(201).json({ message: 'Bank registered successfully', acronym: acronym });
      }
    );
  });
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

  if (Boolean(country) !== Boolean(currency)) {
    return res.status(400).json({ message: 'Country and currency must be provided together' });
  }

  const tempPassword = Math.random().toString(36).slice(-10);
  const hashedPassword = await bcrypt.hash(tempPassword, 10);
  const acronym = generateAcronym(bankName);

  try {
    db.query(
      "INSERT INTO banks (name, email, password, acronym, profile_url, country, currency, email_status) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')",
      [bankName, email, hashedPassword, acronym, profile_url, country, currency],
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
        'UPDATE banks SET name = ?, email = ?, acronym = ? WHERE id = ?',
        [bankName, email, newAcronym, bankId],
        (updateErr, result) => {
          if (updateErr) return res.status(500).json({ error: 'Failed to update profile' });

          if (result.affectedRows === 0) {
            return res.status(404).json({ message: 'Bank not found' });
          }

          return res.status(200).json({
            message: 'Profile updated successfully',
            data: {
              name: bankName,
              email: email,
              acronym: newAcronym
            }
          });
        }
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