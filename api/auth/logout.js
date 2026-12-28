import {
  checkSameOrigin,
  clearSessionCookie,
  methodGuard,
  sendJson,
} from "../_lib.js";

export default async function handler(req, res) {
  if (!methodGuard(req, res, "POST")) return;
  if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });
  res.setHeader("Set-Cookie", clearSessionCookie(req));
  return sendJson(res, 200, { ok: true, message: "Vous êtes déconnecté. À bientôt !" });
}
