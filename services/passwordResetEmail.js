const BREVO_EMAIL_ENDPOINT = 'https://api.brevo.com/v3/smtp/email';

function escapeHtml(value) {
  return String(value || '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character]);
}

async function getBrevoErrorDetails(response) {
  try {
    const body = await response.json();
    return [body.code, body.message].filter((value) => typeof value === 'string').join(': ');
  } catch (error) {
    return '';
  }
}

async function sendPasswordResetCode({ email, firstName, code }) {
  const apiKey = process.env.BREVO_API_KEY?.trim() || process.env.API_KEY?.trim();
  const senderEmail = process.env.BREVO_SENDER_EMAIL?.trim();

  if (!apiKey || !senderEmail) {
    throw new Error('Password reset email is not configured on the server.');
  }

  const appName = process.env.APP_NAME?.trim() || 'Smart Money Collection';
  const senderName = process.env.BREVO_SENDER_NAME?.trim() || appName;
  const greetingName = firstName || 'there';
  const safeFirstName = escapeHtml(greetingName);
  const safeAppName = escapeHtml(appName);
  const message = {
    sender: { email: senderEmail, name: senderName },
    to: [{ email, name: greetingName }],
    subject: `Reset your ${appName} password`,
    htmlContent: `<html><body><p>Hello ${safeFirstName},</p><p>We received a request to reset the password for your ${safeAppName} account.</p><p>To proceed with resetting your password, please use the verification code below:</p><p style="font-size:24px;font-weight:bold;">${code}</p><p>This code is valid for <strong>10 minutes</strong>. Enter this code in the app to verify your identity and create a new password.</p><p><strong>Security Reminder:</strong></p><ul><li>Never share this verification code with anyone.</li><li>If you didn't request a password reset, please ignore this email. Your current password will remain unchanged.</li></ul><p>Thank you for using ${safeAppName}!</p><p>Best regards,<br><strong>The ${safeAppName} Team</strong></p></body></html>`,
    textContent: `Hello ${greetingName},\n\nWe received a request to reset the password for your ${appName} account.\n\nTo proceed with resetting your password, please use the verification code below:\n\n# ${code}\n\nThis code is valid for 10 minutes. Enter this code in the app to verify your identity and create a new password.\n\nSecurity Reminder:\n- Never share this verification code with anyone.\n- If you didn't request a password reset, please ignore this email. Your current password will remain unchanged.\n\nThank you for using ${appName}!\n\nBest regards,\nThe ${appName} Team`,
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
        `Email provider rejected the password reset email with HTTP ${response.status}${providerError ? `: ${providerError}` : ''}.`,
      );
    }
  } finally {
    clearTimeout(timeout);
  }
}

module.exports = { sendPasswordResetCode };
