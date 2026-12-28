import {
  checkSameOrigin,
  ensureSchema,
  handleError,
  isValidEmail,
  issueConfirmationCode,
  methodGuard,
  normalizeEmail,
  query,
  readJsonBody,
  RESEND_COOLDOWN_MS,
  sendJson,
} from "../_lib.js";

export default async function handler(req, res) {
  if (!methodGuard(req, res, "POST")) return;
  if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });

  try {
    const body = await readJsonBody(req);
    const email = normalizeEmail(body.email);
    if (!isValidEmail(email)) return sendJson(res, 400, { error: "Adresse e-mail invalide." });

    await ensureSchema();
    const rows = await query("SELECT * FROM users WHERE email = $1 LIMIT 1", [email]);
    const user = rows[0];

    // Réponse volontairement identique si le compte n'existe pas ou est déjà confirmé.
    if (!user || user.verified) {
      return sendJson(res, 200, {
        ok: true,
        message: "Si un compte en attente existe avec cet e-mail, un nouveau code vient d'être envoyé.",
      });
    }

    const lastSent = user.last_code_sent_at ? new Date(user.last_code_sent_at).getTime() : 0;
    if (Date.now() - lastSent < RESEND_COOLDOWN_MS) {
      return sendJson(res, 429, { error: "Attendez une minute avant de demander un nouveau code." });
    }

    await issueConfirmationCode(user);
    return sendJson(res, 200, {
      ok: true,
      message: "Si un compte en attente existe avec cet e-mail, un nouveau code vient d'être envoyé.",
    });
  } catch (error) {
    return handleError(res, error, "Renvoi du code impossible");
  }
}
