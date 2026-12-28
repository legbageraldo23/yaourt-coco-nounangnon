import crypto from "node:crypto";
import {
  checkSameOrigin,
  ensureSchema,
  handleError,
  pointsForTotal,
  publicOrder,
  query,
  readJsonBody,
  requireVerifiedUser,
  sendJson,
  sendOrderNotificationEmail,
  validateOrderInput,
} from "./_lib.js";

// Commandes du client connecté : création (prix recalculés côté serveur)
// et historique « Mes commandes ». La commande WhatsApp reste possible sans compte.
export function createOrdersHandler(deps = {}) {
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;
  const checkUser = deps.requireVerifiedUser || requireVerifiedUser;
  const readBody = deps.readJsonBody || readJsonBody;
  const notify = deps.sendOrderNotificationEmail || sendOrderNotificationEmail;

  return async function handler(req, res) {
    try {
      if (req.method === "GET") {
        const user = await checkUser(req, res, deps);
        if (!user) return;
        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `SELECT id, items, total, status, name, quartier, phone, note,
                  points_credited, points_earned, created_at, updated_at
           FROM orders
           WHERE user_id = $1
           ORDER BY created_at DESC
           LIMIT 100`,
          [user.id],
        );
        return sendJson(res, 200, { ok: true, orders: rows.map((row) => publicOrder(row)) });
      }

      if (req.method === "POST") {
        if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });
        const user = await checkUser(req, res, deps);
        if (!user) return;

        const body = await readBody(req);
        const validated = validateOrderInput(body);
        if (validated.error) return sendJson(res, 400, { error: validated.error });

        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `INSERT INTO orders (id, user_id, items, total, status, name, quartier, phone, note)
           VALUES ($1, $2, $3::jsonb, $4, 'en_attente', $5, $6, $7, $8)
           RETURNING id, items, total, status, name, quartier, phone, note,
                     points_credited, points_earned, created_at, updated_at`,
          [
            crypto.randomUUID(),
            user.id,
            JSON.stringify(validated.items),
            validated.total,
            validated.name,
            validated.quartier,
            validated.phone,
            validated.note,
          ],
        );
        const order = publicOrder(rows[0]);

        // Notification e-mail à l'admin : ne bloque jamais la commande.
        try {
          await notify(order, user);
        } catch (error) {
          console.error("Notification de commande impossible", error);
        }

        return sendJson(res, 201, {
          ok: true,
          order,
          pointsToEarn: pointsForTotal(order.total),
          message: `Commande enregistrée ! Total ${order.total} F. Nous vous contacterons au ${order.phone} pour confirmer. À la livraison, vous gagnerez ${pointsForTotal(order.total)} point(s) bonus.`,
        });
      }

      res.setHeader("Allow", "GET, POST");
      return sendJson(res, 405, { error: "Méthode non autorisée." });
    } catch (error) {
      return handleError(res, error, "Commandes impossibles");
    }
  };
}

export default createOrdersHandler();
