import {
  CODE_MAX_ATTEMPTS,
  checkSameOrigin,
  codeMatches,
  createSessionToken,
  ensureSchema,
  handleError,
  isValidEmail,
  methodGuard,
  normalizeEmail,
  publicUser,
  query,
  readJsonBody,
  sendJson,
  sessionCookie,
  syncAdminFlag,
} from "../_lib.js";

export default async function handler(req, res) {
  if (!methodGuard(req, res, "POST")) return;
  if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });

  try {
    const body = await readJsonBody(req);
    const email = normalizeEmail(body.email);
    const code = String(body.code || "").trim();

    if (!isValidEmail(email)) return sendJson(res, 400, { error: "Adresse e-mail invalide." });
    if (!/^\d{6}$/.test(code)) return sendJson(res, 400, { error: "Saisissez le code à 6 chiffres reçu par e-mail." });

    await ensureSchema();
    const rows = await query("SELECT * FROM users WHERE email = $1 LIMIT 1", [email]);
    const user = rows[0];
    if (!user) return sendJson(res, 400, { error: "Code incorrect ou expiré." });
    if (user.verified) {
      return sendJson(res, 200, { ok: true, alreadyVerified: true, message: "Compte déjà confirmé. Connectez-vous." });
    }
    if (!user.code_hash || !user.code_expires_at || new Date(user.code_expires_at).getTime() < Date.now()) {
      return sendJson(res, 400, { error: "Ce code a expiré. Demandez un nouveau code.", codeExpired: true });
    }
    if (Number(user.code_attempts || 0) >= CODE_MAX_ATTEMPTS) {
      return sendJson(res, 429, { error: "Trop de tentatives. Demandez un nouveau code.", codeExpired: true });
    }

    if (!codeMatches(email, code, user.code_hash)) {
      const attempts = Number(user.code_attempts || 0) + 1;
      await query("UPDATE users SET code_attempts = $1, updated_at = NOW() WHERE id = $2", [attempts, user.id]);
      const remaining = Math.max(0, CODE_MAX_ATTEMPTS - attempts);
      return sendJson(res, 400, {
        error: remaining > 0 ? `Code incorrect. Il reste ${remaining} tentative${remaining > 1 ? "s" : ""}.` : "Code incorrect. Demandez un nouveau code.",
        codeExpired: remaining === 0,
      });
    }

    const updatedRows = await query(
      `UPDATE users
       SET verified = TRUE, code_hash = NULL, code_expires_at = NULL, code_attempts = 0,
           login_attempts = 0, locked_until = NULL, updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [user.id],
    );
    const verifiedUser = await syncAdminFlag(updatedRows[0]);
    res.setHeader("Set-Cookie", sessionCookie(req, createSessionToken(verifiedUser)));
    return sendJson(res, 200, {
      ok: true,
      user: publicUser(verifiedUser),
      message: "Compte confirmé. Bienvenue chez Yaourt Coco Nounangnon !",
    });
  } catch (error) {
    return handleError(res, error, "Confirmation impossible");
  }
}
