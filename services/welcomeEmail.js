const db = require('../models/db');

const BREVO_EMAIL_ENDPOINT = 'https://api.brevo.com/v3/smtp/email';
const BREVO_CONTACTS_ENDPOINT = 'https://api.brevo.com/v3/contacts';

function escapeHtml(value) {
  return String(value || '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character]);
}

function query(sql, values) {
  return new Promise((resolve, reject) => {
    db.query(sql, values, (error, result) => {
      if (error) return reject(error);
      return resolve(result);
    });
  });
}

async function resetEmailClaim(bankId) {
  try {
    await query(
      "UPDATE banks SET email_status = 'pending' WHERE id = ? AND email_status = 'sending'",
      [bankId],
    );
  } catch (error) {
    console.log('Could not reset welcome email status:', error);
  }
}

async function getBrevoErrorDetails(response) {
  try {
    const body = await response.json();
    return [body.code, body.message].filter((value) => typeof value === 'string').join(': ');
  } catch (error) {
    return '';
  }
}

async function sendWelcomeEmail(bank) {
  const apiKey = process.env.BREVO_API_KEY?.trim() || process.env.API_KEY?.trim();
  const senderEmail = process.env.BREVO_SENDER_EMAIL?.trim();
  const rawUserListId = process.env.BREVO_USER_LIST_ID?.trim();
  const userListId = Number(rawUserListId);

  if (!apiKey || !senderEmail || !rawUserListId) {
    console.log('Brevo signup sync is not configured: API_KEY, BREVO_SENDER_EMAIL, and BREVO_USER_LIST_ID are required.');
    return;
  }

  if (!Number.isSafeInteger(userListId) || userListId <= 0) {
    console.log('BREVO_USER_LIST_ID must be a positive integer.');
    return;
  }

  let claimResult;
  try {
    claimResult = await query(
      "UPDATE banks SET email_status = 'sending' WHERE id = ? AND email_status = 'pending'",
      [bank.id],
    );
  } catch (error) {
    console.log('Could not claim the welcome email:', error);
    return;
  }

  if (claimResult.affectedRows !== 1) return;

  const bankName = String(bank.name || '').trim();
  const contactsController = new AbortController();
  const contactsTimeout = setTimeout(() => contactsController.abort(), 10000);

  try {
    const contactsResponse = await fetch(BREVO_CONTACTS_ENDPOINT, {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'api-key': apiKey,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        email: bank.email,
        attributes: { FIRSTNAME: bankName },
        listIds: [userListId],
        updateEnabled: true,
      }),
      signal: contactsController.signal,
    });

    if (!contactsResponse.ok) {
      const providerError = await getBrevoErrorDetails(contactsResponse);
      await resetEmailClaim(bank.id);
      console.log(
        `Brevo rejected the contact-list request with HTTP ${contactsResponse.status}${providerError ? `: ${providerError}` : ''}.`,
      );
      return;
    }

    console.log('Brevo contact added to the configured user list.');
  } catch (error) {
    await resetEmailClaim(bank.id);
    console.log('Brevo contact-list request failed:', error);
    return;
  } finally {
    clearTimeout(contactsTimeout);
  }

  const safeBankName = escapeHtml(bankName || 'there');
  const senderName = process.env.BREVO_SENDER_NAME?.trim() || 'Bank Collection';
  const message = {
    sender: { email: senderEmail, name: senderName },
    to: [{ email: bank.email, ...(bankName ? { name: bankName } : {}) }],
    subject: 'Welcome to Smart Money Collection!',
    htmlContent: `<html><body><p>Hello ${safeBankName},</p><p>Welcome to <strong>Smart Money Collection!</strong></p><p>We're excited to have you on board. Your account has been successfully created, and your collection management journey starts here.</p><p>With Smart Money Collection, you can manage customers, track collections, monitor returns, and keep your bank's collection activity organized - all in one place.</p><p>We're here to help you save time, stay organized, and focus on growing your business.</p><p><strong>Let's make managing your collections easier than ever!</strong></p><p>Best Regards,<br><strong>Smart Money Collection Team</strong></p></body></html>`,
    textContent: `Hello ${bankName || 'there'},\n\nWelcome to Smart Money Collection!\n\nWe're excited to have you on board. Your account has been successfully created, and your collection management journey starts here.\n\nWith Smart Money Collection, you can manage customers, track collections, monitor returns, and keep your bank's collection activity organized - all in one place.\n\nWe're here to help you save time, stay organized, and focus on growing your business.\n\nLet's make managing your collections easier than ever!\n\nBest Regards,\nSmart Money Collection Team`,
  };

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);

  try {
    const response = await fetch(BREVO_EMAIL_ENDPOINT, {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'api-key': apiKey,
        'content-type': 'application/json',
      },
      body: JSON.stringify(message),
      signal: controller.signal,
    });

    if (!response.ok) {
      const providerError = await getBrevoErrorDetails(response);
      throw new Error(
        `Brevo rejected the welcome email with HTTP ${response.status}${providerError ? `: ${providerError}` : ''}.`,
      );
    }

    const result = await query(
      "UPDATE banks SET email_status = 'sent' WHERE id = ? AND email_status = 'sending'",
      [bank.id],
    );
    if (result.affectedRows !== 1) {
      console.log('Brevo accepted the welcome email, but its status was not updated.');
      return;
    }

    console.log('Brevo accepted the welcome email.');
  } catch (error) {
    await resetEmailClaim(bank.id);
    console.log('Could not send the welcome email:', error);
  } finally {
    clearTimeout(timeout);
  }
}

module.exports = { sendWelcomeEmail };