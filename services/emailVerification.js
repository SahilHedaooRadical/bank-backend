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

async function sendEmailVerificationCode({ email, firstName, code }) {
  const apiKey = process.env.BREVO_API_KEY?.trim() || process.env.API_KEY?.trim();
  const senderEmail = process.env.BREVO_SENDER_EMAIL?.trim();

  if (!apiKey || !senderEmail) {
    throw new Error('Email verification is not configured on the server.');
  }

  const appName = process.env.APP_NAME?.trim() || 'Smart Money Collection';
  const senderName = process.env.BREVO_SENDER_NAME?.trim() || appName;
  const safeFirstName = escapeHtml(firstName || 'there');
  const safeAppName = escapeHtml(appName);
  const message = {
    sender: { email: senderEmail, name: senderName },
    to: [{ email, name: firstName || undefined }],
    subject: `Verify your email for ${appName}`,
    htmlContent: `<html><body><p>Hello ${safeFirstName},</p><p>We received a request to verify your email address for your ${safeAppName} account.</p><p>Please use the verification code below to confirm your email address:</p><p style="font-size:24px;font-weight:bold;">${code}</p><p>This code is valid for <strong>10 minutes</strong>. Enter this code in the app to complete your email verification.</p><p><strong>Security Reminder:</strong></p><ul><li>Do not share this verification code with anyone.</li><li>Our team will never ask you for your OTP.</li><li>If you didn't request this verification, you can safely ignore this email.</li></ul><p>Thank you!</p><p>Best regards,<br><strong>The ${safeAppName} Team</strong></p></body></html>`,
    textContent: `Hello ${firstName || 'there'},\n\nWe received a request to verify your email address for your ${appName} account.\n\nPlease use the verification code below to confirm your email address:\n\n# ${code}\n\nThis code is valid for 10 minutes. Enter this code in the app to complete your email verification.\n\nSecurity Reminder:\n- Do not share this verification code with anyone.\n- If you didn't request this verification, you can safely ignore this email.\n\nThank you!\n\nBest regards,\nThe ${appName} Team`,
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
        `Email provider rejected the verification email with HTTP ${response.status}${providerError ? `: ${providerError}` : ''}.`,
      );
    }
  } finally {
    clearTimeout(timeout);
  }
}

module.exports = { sendEmailVerificationCode };
