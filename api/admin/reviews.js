import {
  checkSameOrigin,
  ensureSchema,
  handleError,
  publicReview,
  query,
  readJsonBody,
  requireAdmin,
  sendJson,
} from "../_lib.js";

// Administration des avis : liste complète (visibles et masqués) et
// masquer / réafficher un avis via POST ou PATCH { id, visible }.
export function createAdminReviewsHandler(deps = {}) {
  const checkAdmin = deps.requireAdmin || requireAdmin;
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;
  const readBody = deps.readJsonBody || readJsonBody;

  return async function handler(req, res) {
    try {
      if (req.method === "GET") {
        const admin = await checkAdmin(req, res, deps);
        if (!admin) return;
        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `SELECT r.id, r.rating, r.comment, r.is_visible, r.created_at, r.updated_at, u.name, u.email
           FROM reviews r
           JOIN users u ON u.id = r.user_id
           ORDER BY r.updated_at DESC, r.created_at DESC
           LIMIT 200`,
        );
        const reviews = rows.map((row) => ({
          ...publicReview(row, { includeVisibility: true }),
          email: row.email || "",
        }));
        return sendJson(res, 200, { ok: true, reviews });
      }

      if (req.method === "POST" || req.method === "PATCH") {
        if (!checkSameOrigin(req)) {
          return sendJson(res, 403, { error: "Requête refusée." });
        }
        const admin = await checkAdmin(req, res, deps);
        if (!admin) return;

        const body = await readBody(req);
        const id = String(body.id || "").trim();
        if (!id || typeof body.visible !== "boolean") {
          return sendJson(res, 400, { error: "Précisez l'avis et sa visibilité." });
        }

        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `UPDATE reviews
           SET is_visible = $1, updated_at = NOW()
           WHERE id = $2
           RETURNING id, rating, comment, is_visible, created_at, updated_at`,
          [body.visible, id],
        );
        if (!rows[0]) return sendJson(res, 404, { error: "Avis introuvable." });
        return sendJson(res, 200, {
          ok: true,
          review: publicReview(rows[0], { includeVisibility: true }),
          message: body.visible ? "Avis réaffiché sur le site." : "Avis masqué du site.",
        });
      }

      res.setHeader("Allow", "GET, POST, PATCH");
      return sendJson(res, 405, { error: "Méthode non autorisée." });
    } catch (error) {
      return handleError(res, error, "Administration des avis impossible");
    }
  };
}

export default createAdminReviewsHandler();
