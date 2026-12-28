import crypto from "node:crypto";
import {
  checkSameOrigin,
  ensureSchema,
  handleError,
  publicNews,
  query,
  readJsonBody,
  requireAdmin,
  sendJson,
  validateNewsInput,
} from "../_lib.js";

// Administration des nouveautés : liste complète, créer/modifier,
// masquer/réafficher (visible) et supprimer (action: "delete").
export function createAdminNewsHandler(deps = {}) {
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
          `SELECT id, title, body, is_visible, created_at, updated_at
           FROM news
           ORDER BY created_at DESC
           LIMIT 100`,
        );
        return sendJson(res, 200, {
          ok: true,
          news: rows.map((row) => publicNews(row, { includeVisibility: true })),
        });
      }

      if (req.method === "POST" || req.method === "PATCH" || req.method === "DELETE") {
        if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });
        const admin = await checkAdmin(req, res, deps);
        if (!admin) return;
        const body = await readBody(req);
        if (!deps.runQuery) await prepareSchema();

        if (req.method === "DELETE" || body.action === "delete") {
          const id = String(body.id || "").trim();
          if (!id) return sendJson(res, 400, { error: "Précisez la nouveauté à supprimer." });
          const rows = await runQuery("DELETE FROM news WHERE id = $1 RETURNING id", [id]);
          if (!rows[0]) return sendJson(res, 404, { error: "Nouveauté introuvable." });
          return sendJson(res, 200, { ok: true, message: "Nouveauté supprimée." });
        }

        const validated = validateNewsInput(body);
        if (validated.error) return sendJson(res, 400, { error: validated.error });

        if (body.id) {
          const rows = await runQuery(
            `UPDATE news
             SET title = $1, body = $2, is_visible = $3, updated_at = NOW()
             WHERE id = $4
             RETURNING id, title, body, is_visible, created_at, updated_at`,
            [validated.title, validated.body, validated.visible, String(body.id)],
          );
          if (!rows[0]) return sendJson(res, 404, { error: "Nouveauté introuvable." });
          return sendJson(res, 200, {
            ok: true,
            item: publicNews(rows[0], { includeVisibility: true }),
            message: "Nouveauté mise à jour.",
          });
        }

        const rows = await runQuery(
          `INSERT INTO news (id, title, body, is_visible)
           VALUES ($1, $2, $3, $4)
           RETURNING id, title, body, is_visible, created_at, updated_at`,
          [crypto.randomUUID(), validated.title, validated.body, validated.visible],
        );
        return sendJson(res, 201, {
          ok: true,
          item: publicNews(rows[0], { includeVisibility: true }),
          message: validated.visible
            ? "Nouveauté publiée sur le site."
            : "Nouveauté enregistrée en masqué.",
        });
      }

      res.setHeader("Allow", "GET, POST, PATCH, DELETE");
      return sendJson(res, 405, { error: "Méthode non autorisée." });
    } catch (error) {
      return handleError(res, error, "Administration des nouveautés impossible");
    }
  };
}

export default createAdminNewsHandler();
