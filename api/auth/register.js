import crypto from "node:crypto";
import {
  cleanText,
  ensureSchema,
  handleError,
  hashPassword,
  isValidEmail,
  issueConfirmationCode,
  methodGuard,
  normalizeEmail,
  query,
  readJsonBody,
  RESEND_COOLDOWN_MS,
  sendJson,
  checkSameOrigin,
} from "../_lib.js";

export default async function handler(req, res) {
  if (!methodGuard(req, res, "POST")) return;
  if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });

  try {
    const body = await readJsonBody(req);
    const name = cleanText(body.name, 80);
    const email = normalizeEmail(body.email);
    const password = String(body.password || "");
    const quartier = cleanText(body.quartier, 120);

    if (name.length < 2) return sendJson(res, 400, { error: "Indiquez votre nom." });
    if (!isValidEmail(email)) return sendJson(res, 400, { error: "Adresse e-mail invalide." });
    if (password.length < 8 || password.length > 128) {
      return sendJson(res, 400, { error: "Le mot de passe doit contenir au moins 8 caractères." });
    }

    await ensureSchema();
    const existingRows = await query("SELECT * FROM users WHERE email = $1 LIMIT 1", [email]);
    const existing = existingRows[0];

    if (existing?.verified) {
      return sendJson(res, 409, {
        error: "Un compte existe déjà avec cet e-mail. Connectez-vous.",
        needsLogin: true,
      });
    }

    const passwordHash = await hashPassword(password);
    let user;
    if (existing) {
      const lastSent = existing.last_code_sent_at ? new Date(existing.last_code_sent_at).getTime() : 0;
      if (Date.now() - lastSent < RESEND_COOLDOWN_MS) {
        return sendJson(res, 429, {
          error: "Un code vient d'être envoyé. Attendez une minute avant d'en demander un autre.",
          needsVerification: true,
          email,
        });
      }
      const rows = await query(
        `UPDATE users
         SET name = $1, password_hash = $2, quartier = $3, updated_at = NOW()
         WHERE id = $4
         RETURNING *`,
        [name, passwordHash, quartier || null, existing.id],
      );
      user = rows[0];
    } else {
      const rows = await query(
        `INSERT INTO users (id, name, email, password_hash, quartier)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *`,
        [crypto.randomUUID(), name, email, passwordHash, quartier || null],
      );
      user = rows[0];
    }

    try {
      await issueConfirmationCode(user);
    } catch (error) {
      console.error("Envoi du code Brevo impossible", error);
      return sendJson(res, 502, {
        error: "Votre compte est créé, mais l'e-mail de confirmation n'a pas pu partir. Réessayez dans quelques minutes.",
        needsVerification: true,
        email,
      });
    }

    return sendJson(res, 201, {
      ok: true,
      needsVerification: true,
      email,
      message: "Compte créé. Saisissez le code à 6 chiffres reçu par e-mail.",
    });
  } catch (error) {
    return handleError(res, error, "Inscription impossible");
  }
}
