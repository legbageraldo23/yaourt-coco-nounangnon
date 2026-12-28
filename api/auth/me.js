import {
  getSessionUser,
  handleError,
  methodGuard,
  publicUser,
  sendJson,
  syncAdminFlag,
} from "../_lib.js";

export default async function handler(req, res) {
  if (!methodGuard(req, res, "GET")) return;

  try {
    let user = await getSessionUser(req);
    if (!user || !user.verified) return sendJson(res, 200, { user: null });
    user = await syncAdminFlag(user);
    return sendJson(res, 200, { user: publicUser(user) });
  } catch (error) {
    return handleError(res, error, "Lecture de session impossible");
  }
}
