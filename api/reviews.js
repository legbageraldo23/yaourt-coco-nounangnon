import crypto from "node:crypto";
import {
  checkSameOrigin,
  ensureSchema,
  getSessionUser,
  handleError,
  publicReview,
  query,
  readJsonBody,
  requireVerifiedUser,
  sendJson,
  validateReviewInput,
} from "./_lib.js";

// Avis clients : un seul avis par client connecté et vérifié.
// Republier remplace (met à jour) l'avis existant du client (upsert sur user_id).
export function createReviewsHandler(deps = {}) {
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;
  const loadUser = deps.loadUser || ((req) => getSessionUser(req, deps));
  const checkUser = deps.requireVerifiedUser || requireVerifiedUser;
  const readBody = deps.readJsonBody || readJsonBody;

  return async function handler(req, res) {
    try {
      if (req.method === "GET") {
        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `SELECT r.id, r.rating, r.comment, r.created_at, r.updated_at, u.name
           FROM reviews r
           JOIN users u ON u.id = r.user_id
           WHERE r.is_visible = TRUE AND u.verified = TRUE
           ORDER BY r.updated_at DESC, r.created_at DESC
           LIMIT 100`,
        );
        const reviews = rows.map((row) => publicReview(row));
        const count = reviews.length;
        const average = count
          ? Math.round((reviews.reduce((sum, review) => sum + review.rating, 0) / count) * 10) / 10
          : null;

        let myReview = null;
        try {
          const user = await loadUser(req);
          if (user && user.verified) {
            const mine = await runQuery(
              `SELECT r.id, r.rating, r.comment, r.is_visible, r.created_at, r.updated_at, u.name
               FROM reviews r
               JOIN users u ON u.id = r.user_id
               WHERE r.user_id = $1
               LIMIT 1`,
              [user.id],
            );
            if (mine[0]) myReview = publicReview(mine[0], { includeVisibility: true });
          }
        } catch {
          myReview = null;
        }

        return sendJson(res, 200, { ok: true, reviews, average, count, myReview });
      }

      if (req.method === "POST") {
        if (!checkSameOrigin(req)) {
          return sendJson(res, 403, { error: "Requête refusée." });
        }
        const user = await checkUser(req, res, deps);
        if (!user) return;

        const body = await readBody(req);
        const validated = validateReviewInput(body);
        if (validated.error) return sendJson(res, 400, { error: validated.error });

        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `INSERT INTO reviews (id, user_id, rating, comment, is_visible, created_at, updated_at)
           VALUES ($1, $2, $3, $4, TRUE, NOW(), NOW())
           ON CONFLICT (user_id) DO UPDATE
             SET rating = EXCLUDED.rating,
                 comment = EXCLUDED.comment,
                 updated_at = NOW()
           RETURNING id, rating, comment, is_visible, created_at, updated_at`,
          [crypto.randomUUID(), user.id, validated.rating, validated.comment],
        );
        const review = publicReview(
          { ...rows[0], name: user.name },
          { includeVisibility: true },
        );
        return sendJson(res, 200, {
          ok: true,
          review,
          message: review.isVisible
            ? "Merci ! Votre avis est publié."
            : "Merci ! Votre avis a été mis à jour. Il est en cours de modération.",
        });
      }

      res.setHeader("Allow", "GET, POST");
      return sendJson(res, 405, { error: "Méthode non autorisée." });
    } catch (error) {
      return handleError(res, error, "Avis clients impossible");
    }
  };
}

export default createReviewsHandler();
