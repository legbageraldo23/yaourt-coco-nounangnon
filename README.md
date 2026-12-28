# Yaourt Coco Nounangnon — site avec comptes clients

Version 2 du site de vente Yaourt Coco Nounangnon à Parakou, prête à déployer sur Vercel via GitHub.

- Site actuel : https://yaourt-coco-nounangnon.vercel.app/
- Dépôt GitHub : `legbageraldo23/yaourt-coco-nounangnon`
- Commande WhatsApp : 2290161220749, possible **sans compte**
- Comptes clients : inscription, code de confirmation à 6 chiffres envoyé par e-mail via Brevo, connexion, déconnexion, préremplissage du nom et du quartier dans le formulaire de commande
- Administrateur : rôle `is_admin` en base et/ou e-mail listé dans `ADMIN_EMAILS`, bouton **Admin** visible uniquement pour les administrateurs, tableau de bord avec statistiques et liste des clients

## Architecture

```text
index.html                 Page du site (catalogue, panier, quiz, commande WhatsApp, interface comptes)
api/_lib.js                Fonctions communes : base Neon, hachage, codes, session, envoi Brevo
api/auth/register.js       POST /api/auth/register
api/auth/verify.js         POST /api/auth/verify
api/auth/resend.js         POST /api/auth/resend
api/auth/login.js          POST /api/auth/login
api/auth/logout.js         POST /api/auth/logout
api/auth/me.js             GET  /api/auth/me (renvoie aussi isAdmin)
api/admin.js               GET/POST /api/admin?resource=clients|stats|reviews|orders|news|points
                           (admin uniquement, UNE fonction consolidée : limite Vercel Hobby 12 fonctions)
api/reviews.js             GET/POST /api/reviews (avis clients)
api/orders.js              GET/POST /api/orders (commandes client connecté)
api/news.js                GET  /api/news (nouveautés publiques)
api/points.js              GET  /api/points (points du client connecté)
package.json               Une seule dépendance : @neondatabase/serverless
tests/auth.test.mjs        Tests locaux sans secret réel
.env.example               Noms des variables, sans vraie valeur
```

Sécurité mise en place :

- mots de passe hachés avec **scrypt + sel aléatoire** ;
- codes de confirmation à 6 chiffres **hachés en HMAC**, valables **15 minutes**, **5 tentatives maximum**, renvoi limité à 1 par minute ;
- cookie de session `ycn_session` **httpOnly**, `SameSite=Lax`, `Secure` en HTTPS, signé en HMAC avec `AUTH_SECRET`, durée 30 jours ;
- blocage temporaire après 8 échecs de connexion ;
- aucun secret dans le code ni dans GitHub ;
- endpoints `/api/admin?resource=…` réservés aux administrateurs : `401` si non connecté, `403` si connecté mais non admin ; la liste des clients ne contient jamais de hash de mot de passe ni de code de confirmation.

**Limite Vercel Hobby (12 Serverless Functions)** : le projet compte **11 fonctions** (6 auth + 1 admin consolidée + reviews/orders/news/points). Ne pas créer de nouveau fichier sous `api/` sans regrouper un endpoint existant, sinon le déploiement échoue.

## Choix de la base de données : Neon Postgres gratuit

La solution retenue est **Neon Postgres via l'intégration Vercel Marketplace**, parce que :

1. le plan **Free** de Neon suffit largement pour des comptes clients (une seule petite table `users`) ;
2. l'intégration Vercel crée la base et injecte automatiquement `DATABASE_URL` dans le projet, sans copier de mot de passe à la main ;
3. le pilote officiel `@neondatabase/serverless` fonctionne en HTTP dans les fonctions serverless Vercel, sans pool de connexions à gérer ;
4. la table `users` est créée automatiquement au premier appel (`CREATE TABLE IF NOT EXISTS`), donc aucune migration manuelle.

Alternatives écartées : Supabase (compte et clés supplémentaires à gérer), Vercel KV/Postgres (anciens produits remplacés par les intégrations Marketplace), fichier JSON dans le dépôt (non persistant et dangereux pour des mots de passe, même hachés).

## Variables d'environnement

Déjà présentes sur Vercel (ne pas les recréer) :

| Variable | Valeur |
| --- | --- |
| `BREVO_API_KEY` | clé API Brevo `yaourt-coco-site`, type Sensitive |
| `BREVO_SENDER_EMAIL` | adresse expéditrice vérifiée dans Brevo |
| `BREVO_SENDER_NAME` | `Yaourt Coco Nounangnon` |

À ajouter :

| Variable | Origine |
| --- | --- |
| `DATABASE_URL` | injectée automatiquement par l'intégration Neon (voir étape 1) |
| `AUTH_SECRET` | secret aléatoire d'au moins 32 caractères à générer (voir étape 2), type Sensitive, environnements Production, Preview et Development |
| `ADMIN_EMAILS` | e-mail(s) administrateur(s), séparés par des virgules, à régler sur Vercel (voir étape 2 bis) ; ne jamais mettre d'e-mail personnel dans le code public |

## Étapes restantes pour le déploiement

### 1. Créer la base Neon gratuite depuis Vercel

1. Ouvrir le projet Vercel `yaourt-coco-nounangnon` (compte `legbageraldo23`).
2. Aller dans l'onglet **Storage** du projet, puis **Create Database** / **Browse Marketplace** et choisir **Neon**.
3. Choisir le plan **Free** (aucune carte bancaire), accepter les conditions de Neon si demandées, et créer la base (nom libre, par exemple `yaourt-coco-db`, région la plus proche proposée).
4. Connecter la base au projet `yaourt-coco-nounangnon` pour les environnements **Production, Preview et Development**.
5. Vérifier dans **Settings → Environment Variables** que `DATABASE_URL` est bien apparue. Ne jamais copier sa valeur dans la conversation ni dans GitHub.

> Si Vercel demande un préfixe personnalisé pour les variables, laisser le préfixe par défaut afin d'obtenir exactement `DATABASE_URL`. Si un autre nom est imposé, renommer/copier la variable en `DATABASE_URL` dans Settings → Environment Variables.

### 2. Générer et ajouter `AUTH_SECRET`

Générer un secret aléatoire d'au moins 32 caractères, par exemple avec :

```bash
openssl rand -hex 32
```

Puis dans Vercel : **Settings → Environment Variables → Add New** :

- Name : `AUTH_SECRET`
- Value : le secret généré (le coller directement dans Vercel, jamais dans la conversation ni dans GitHub)
- Type : **Sensitive**
- Environnements : **Production, Preview, Development**

Attention : changer `AUTH_SECRET` plus tard déconnectera tous les clients et invalidera les codes en attente. Ce n'est pas grave, mais il faudra le savoir.

### 2 bis. Rendre un compte administrateur avec `ADMIN_EMAILS`

Dans Vercel : **Settings → Environment Variables → Add New** :

- Name : `ADMIN_EMAILS`
- Value : l'e-mail du compte client à rendre administrateur (plusieurs e-mails possibles, séparés par des virgules)
- Environnements : **Production, Preview, Development**

Au prochain appel de connexion, de vérification du code ou de `/api/auth/me`, le compte correspondant reçoit `is_admin = TRUE` en base (colonne ajoutée automatiquement par migration idempotente) et voit le bouton **Admin** dans l'en-tête. Le tableau de bord affiche le total des clients, les comptes vérifiés, les inscriptions des 7 derniers jours et la liste des clients avec recherche et badges Admin / Vérifié / En attente.

Retirer un e-mail de `ADMIN_EMAILS` ne retire pas automatiquement `is_admin` déjà persisté en base ; pour révoquer un administrateur, mettre aussi `is_admin = FALSE` dans Neon.

### 3. Envoyer le code sur GitHub

Remplacer le contenu du dépôt `legbageraldo23/yaourt-coco-nounangnon` par les fichiers de ce dossier :

```text
index.html
api/_lib.js
api/auth/register.js
api/auth/verify.js
api/auth/resend.js
api/auth/login.js
api/auth/logout.js
api/auth/me.js
api/admin.js
api/reviews.js
api/orders.js
api/news.js
api/points.js
package.json
package-lock.json   (généré par npm install, à inclure)
README.md
.gitignore
.env.example
tests/auth.test.mjs (facultatif en production, utile pour la maintenance)
```

Ne pas envoyer : `node_modules/`, `.env*` (sauf `.env.example`), `.vercel/`.

Message de commit suggéré : `Tableau de bord administrateur` (ou `Comptes clients avec confirmation e-mail Brevo` pour la première mise en ligne).

### 4. Redéployer sur Vercel

Le push sur la branche `main` déclenche normalement un déploiement automatique. Sinon : projet Vercel → **Deployments → Redeploy** (nécessaire aussi pour que les nouvelles variables d'environnement prennent effet).

Vercel détecte `package.json`, installe `@neondatabase/serverless`, sert `index.html` en statique et les fichiers `api/auth/*.js` comme fonctions serverless Node. Aucun réglage de build à changer (framework : Other, racine `./`).

### 5. Tester en production

1. Ouvrir https://yaourt-coco-nounangnon.vercel.app/ et vérifier que catalogue, panier, quiz et commande WhatsApp fonctionnent toujours sans compte.
2. Cliquer **Créer un compte**, s'inscrire avec une vraie adresse e-mail de test, un mot de passe d'au moins 8 caractères et un quartier.
3. Vérifier la réception de l'e-mail Brevo « Votre code de confirmation — Yaourt Coco Nounangnon » (expéditeur vérifié dans Brevo), saisir le code à 6 chiffres.
4. Vérifier l'état connecté dans l'en-tête (« Bonjour, … » + Déconnexion) et le préremplissage du nom et du quartier dans « Vos coordonnées ».
5. Se déconnecter, se reconnecter avec le même e-mail et mot de passe.
6. Tester un code faux, un code expiré (après 15 minutes) et le bouton « Renvoyer le code ».
7. Se connecter avec le compte dont l'e-mail est dans `ADMIN_EMAILS` : le bouton **Admin** doit apparaître dans l'en-tête et ouvrir le tableau de bord (statistiques, liste des clients, recherche). Vérifier qu'un compte client ordinaire ne voit pas ce bouton et que `/api/admin?resource=clients` lui répond `403` (et `401` sans connexion).
8. En cas d'erreur 500 sur `/api/auth/*` ou `/api/admin`, vérifier d'abord que `DATABASE_URL`, `AUTH_SECRET` et `ADMIN_EMAILS` existent sur l'environnement Production, puis consulter les logs dans Vercel → projet → **Logs**.

## Tests locaux

Sans aucun secret réel :

```bash
npm install
npm test
node --check api/_lib.js
node --check api/auth/register.js
# … idem pour les autres fichiers api/auth/*.js
python3 -m http.server 8000   # puis ouvrir http://localhost:8000
```

En local sans variables d'environnement, la page s'affiche et la commande WhatsApp fonctionne ; les appels `/api/auth/*` échouent proprement avec un message en français, sans casser le reste du site.

## Limites connues

- Pas de réinitialisation de mot de passe oublié pour le moment : à ajouter plus tard si des clients le demandent (même principe que le code de confirmation, via Brevo).
- L'expéditeur Brevo est une adresse Gmail vérifiée : les e-mails peuvent parfois arriver en courriers indésirables. Un nom de domaine authentifié dans Brevo améliorerait la délivrabilité, mais ce n'est pas nécessaire pour démarrer.
- Le plan gratuit Brevo limite le nombre d'e-mails quotidiens ; largement suffisant pour des confirmations de compte au démarrage.

## Avis, commandes, nouveautés et points bonus

### Avis clients

- Table `reviews` (créée automatiquement) : un seul avis par client (`user_id` unique), note 1 à 5 étoiles obligatoire, commentaire facultatif de 500 caractères maximum.
- `GET /api/reviews` : avis visibles récents, moyenne et nombre d'avis ; jamais d'e-mail exposé. Si le client est connecté, `myReview` contient son avis actuel.
- `POST /api/reviews` : réservé aux clients connectés et vérifiés. Republier **remplace** l'ancien avis (upsert sur `user_id`) ; un avis masqué par l'admin reste masqué après modification.
- Admin : onglet **Avis** du tableau de bord, `GET /api/admin?resource=reviews` et `POST /api/admin?resource=reviews` avec `{ id, visible }` pour masquer/réafficher.

### Commandes sur le site

- Table `orders` : produits en JSON, total, statut, nom, quartier, téléphone, précision, `points_credited`, `points_earned`.
- `POST /api/orders` : client connecté et vérifié ; les prix sont **recalculés côté serveur** à partir du catalogue officiel dans `api/_lib.js` (`CATALOG` : yaourt 100/200/300 F, chips 200/500 F), les prix envoyés par le navigateur sont ignorés.
- `GET /api/orders` : historique « Mes commandes » du client.
- À chaque nouvelle commande, un e-mail de notification est envoyé via Brevo au premier e-mail de `ADMIN_EMAILS` ; si l'envoi échoue, la commande reste enregistrée.
- Statuts : `en_attente` (En attente) → `confirmee` (Confirmée) → `livree` (Livrée), ou `annulee` (Annulée). Gestion dans l'onglet **Commandes** du tableau de bord (`GET/POST /api/admin?resource=orders`).
- La commande WhatsApp sans compte reste disponible en alternative.

### Nouveautés

- Table `news` : titre, texte, visibilité, dates.
- `GET /api/news` : nouveautés visibles affichées dans la section « Nouveautés » du site.
- Admin : onglet **Nouveautés** (publier, modifier, masquer/réafficher, supprimer) via `GET/POST /api/admin?resource=news` (`{ action: "delete", id }` pour supprimer).

### Points bonus et lots

- Règle : **1 point par tranche de 100 F** de commande au statut **Livrée** (ex. 1 100 F = 11 points). Le crédit n'a lieu qu'une seule fois grâce au garde `points_credited`, même si le statut repasse par « livrée ».
- Solde dans `users.points_balance`, historique dans `points_ledger` ; le client voit « Mes points bonus », les paliers et son historique (`GET /api/points`).
- Paliers de lots **proposés** (modifiables dans `REWARD_TIERS` dans `api/_lib.js`, à ajuster selon les marges réelles) :
  - 50 points = petit pot de yaourt coco offert
  - 100 points = grand pot de yaourt coco offert
  - 200 points = grand format de chips de banane au lait offert
- Admin : dans l'onglet **Clients**, solde de points de chaque client, ajustement manuel (+/- points) et bouton **Lot remis** qui déduit les points du palier choisi (`POST /api/admin?resource=points` avec `{ userId, delta }` ou `{ userId, redeemPoints }`). Un solde ne peut jamais devenir négatif.

### Affiche QR boutique

- `affiche-qr-boutique.png` : affiche A4 portrait haute résolution (2480 × 3508) à imprimer et afficher devant la boutique ; le QR code pointe vers https://yaourt-coco-nounangnon.vercel.app/
- `affiche-qr-boutique.pdf` : même affiche en PDF A4 pour impression.
- Ces deux fichiers sont des livrables d'impression ; il n'est pas nécessaire de les pousser sur GitHub (ils peuvent l'être sans risque, mais ils alourdissent le dépôt).
