import {
  SESSION_COOKIE,
  ensureSchema,
  handleError,
  methodGuard,
  parseCookies,
  publicUser,
  query,
  sendJson,
  verifySessionToken,
} from "../_lib.js";

export default async function handler(req, res) {
  if (!methodGuard(req, res, "GET")) return;

  try {
    const token = parseCookies(req)[SESSION_COOKIE];
    const payload = token ? verifySessionToken(token) : null;
    if (!payload) return sendJson(res, 200, { user: null });

    await ensureSchema();
    const rows = await query(
      "SELECT id, name, email, quartier, verified FROM users WHERE id = $1 LIMIT 1",
      [payload.sub],
    );
    const user = rows[0];
    if (!user || !user.verified) return sendJson(res, 200, { user: null });
    return sendJson(res, 200, { user: publicUser(user) });
  } catch (error) {
    return handleError(res, error, "Lecture de session impossible");
  }
}
