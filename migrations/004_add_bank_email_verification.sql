ALTER TABLE banks
  ADD COLUMN auth_provider VARCHAR(20) NOT NULL DEFAULT 'manual',
  ADD COLUMN email_verified TINYINT(1) NOT NULL DEFAULT 0;

UPDATE banks
SET auth_provider = 'google',
    email_verified = 1
WHERE profile_url IS NOT NULL
  AND TRIM(profile_url) <> '';

CREATE TABLE IF NOT EXISTS bank_email_verifications (
  bank_id INT NOT NULL PRIMARY KEY,
  email VARCHAR(254) NOT NULL,
  code_hash CHAR(64) NOT NULL,
  expires_at DATETIME NOT NULL,
  attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
  last_sent_at DATETIME NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_bank_email_verifications_expires_at (expires_at)
) ENGINE=InnoDB;