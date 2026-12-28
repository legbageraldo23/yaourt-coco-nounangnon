import { ensureSchema, handleError, publicNews, query, sendJson } from "./_lib.js";

// Nouveautés publiques : publications visibles, plus récentes d'abord.
export function createNewsHandler(deps = {}) {
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;

  return async function handler(req, res) {
    if (req.method !== "GET") {
      res.setHeader("Allow", "GET");
      return sendJson(res, 405, { error: "Méthode non autorisée." });
    }
    try {
      if (!deps.runQuery) await prepareSchema();
      const rows = await runQuery(
        `SELECT id, title, body, created_at, updated_at
         FROM news
         WHERE is_visible = TRUE
         ORDER BY created_at DESC
         LIMIT 50`,
      );
      return sendJson(res, 200, { ok: true, news: rows.map((row) => publicNews(row)) });
    } catch (error) {
      return handleError(res, error, "Nouveautés impossibles");
    }
  };
}

export default createNewsHandler();
