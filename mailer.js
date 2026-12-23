require("dotenv").config({ quiet: true });
const nodemailer = require("nodemailer");

const isProd = process.env.NODE_ENV === "production";
let transporter = null;

if (process.env.SMTP_HOST) {
  transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: process.env.SMTP_SECURE === "true", // true for port 465
    auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS || "" } : undefined
  });
} else if (isProd) {
  console.error("WARNING: SMTP_HOST is not set. Password reset emails cannot be sent.");
}

async function sendResetEmail(to, code) {
  if (!transporter) {
    // Only in local development: show the code in the console.
    if (!isProd) console.log(`[DEV ONLY] Password reset code for ${to}: ${code}`);
    return false;
  }
  await transporter.sendMail({
    from: process.env.MAIL_FROM || process.env.SMTP_USER,
    to,
    subject: "Your password reset code",
    text:
      `Your password reset code is: ${code}\n\n` +
      `It expires in 15 minutes. If you did not ask for this, you can ignore this email.`
  });
  return true;
}

module.exports = { sendResetEmail };
