import {
  checkSameOrigin,
  createSessionToken,
  ensureSchema,
  handleError,
  isValidEmail,
  issueConfirmationCode,
  methodGuard,
  normalizeEmail,
  publicUser,
  query,
  readJsonBody,
  RESEND_COOLDOWN_MS,
  sendJson,
  sessionCookie,
  syncAdminFlag,
  verifyPassword,
} from "../_lib.js";

const LOGIN_MAX_ATTEMPTS = 8;
const LOGIN_LOCK_MS = 15 * 60 * 1000;

export default async function handler(req, res) {
  if (!methodGuard(req, res, "POST")) return;
  if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });

  try {
    const body = await readJsonBody(req);
    const email = normalizeEmail(body.email);
    const password = String(body.password || "");
    if (!isValidEmail(email) || !password) {
      return sendJson(res, 400, { error: "Indiquez votre e-mail et votre mot de passe." });
    }

    await ensureSchema();
    const rows = await query("SELECT * FROM users WHERE email = $1 LIMIT 1", [email]);
    let user = rows[0];

    if (!user || !(await verifyPassword(password, user.password_hash))) {
      if (user) {
        const attempts = Number(user.login_attempts || 0) + 1;
        const lockedUntil = attempts >= LOGIN_MAX_ATTEMPTS ? new Date(Date.now() + LOGIN_LOCK_MS).toISOString() : null;
        await query(
          "UPDATE users SET login_attempts = $1, locked_until = $2, updated_at = NOW() WHERE id = $3",
          [attempts, lockedUntil, user.id],
        );
      }
      return sendJson(res, 401, { error: "E-mail ou mot de passe incorrect." });
    }

    if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
      return sendJson(res, 429, { error: "Trop de tentatives de connexion. Réessayez dans 15 minutes." });
    }

    if (!user.verified) {
      const lastSent = user.last_code_sent_at ? new Date(user.last_code_sent_at).getTime() : 0;
      if (Date.now() - lastSent >= RESEND_COOLDOWN_MS) {
        try {
          await issueConfirmationCode(user);
        } catch (error) {
          console.error("Renvoi du code Brevo impossible", error);
        }
      }
      return sendJson(res, 403, {
        error: "Confirmez d'abord votre compte avec le code reçu par e-mail.",
        needsVerification: true,
        email,
      });
    }

    user = await syncAdminFlag(user);
    await query(
      "UPDATE users SET login_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE id = $1",
      [user.id],
    );
    res.setHeader("Set-Cookie", sessionCookie(req, createSessionToken(user)));
    return sendJson(res, 200, { ok: true, user: publicUser(user), message: `Bon retour, ${user.name} !` });
  } catch (error) {
    return handleError(res, error, "Connexion impossible");
  }
}
