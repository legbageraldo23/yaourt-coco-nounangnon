# Yaourt Coco Nounangnon — site avec comptes clients

Version 2 du site de vente Yaourt Coco Nounangnon à Parakou, prête à déployer sur Vercel via GitHub.

- Site actuel : https://yaourt-coco-nounangnon.vercel.app/
- Dépôt GitHub : `legbageraldo23/yaourt-coco-nounangnon`
- Commande WhatsApp : 2290161220749, possible **sans compte**
- Comptes clients : inscription, code de confirmation à 6 chiffres envoyé par e-mail via Brevo, connexion, déconnexion, préremplissage du nom et du quartier dans le formulaire de commande

## Architecture

```text
index.html                 Page du site (catalogue, panier, quiz, commande WhatsApp, interface comptes)
api/_lib.js                Fonctions communes : base Neon, hachage, codes, session, envoi Brevo
api/auth/register.js       POST /api/auth/register
api/auth/verify.js         POST /api/auth/verify
api/auth/resend.js         POST /api/auth/resend
api/auth/login.js          POST /api/auth/login
api/auth/logout.js         POST /api/auth/logout
api/auth/me.js             GET  /api/auth/me
package.json               Une seule dépendance : @neondatabase/serverless
tests/auth.test.mjs        Tests locaux sans secret réel
.env.example               Noms des variables, sans vraie valeur
```

Sécurité mise en place :

- mots de passe hachés avec **scrypt + sel aléatoire** ;
- codes de confirmation à 6 chiffres **hachés en HMAC**, valables **15 minutes**, **5 tentatives maximum**, renvoi limité à 1 par minute ;
- cookie de session `ycn_session` **httpOnly**, `SameSite=Lax`, `Secure` en HTTPS, signé en HMAC avec `AUTH_SECRET`, durée 30 jours ;
- blocage temporaire après 8 échecs de connexion ;
- aucun secret dans le code ni dans GitHub.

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
| `BREVO_SENDER_EMAIL` | `legbageraldo23@gmail.com` |
| `BREVO_SENDER_NAME` | `Yaourt Coco Nounangnon` |

À ajouter :

| Variable | Origine |
| --- | --- |
| `DATABASE_URL` | injectée automatiquement par l'intégration Neon (voir étape 1) |
| `AUTH_SECRET` | secret aléatoire d'au moins 32 caractères à générer (voir étape 2), type Sensitive, environnements Production, Preview et Development |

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
package.json
package-lock.json   (généré par npm install, à inclure)
README.md
.gitignore
.env.example
tests/auth.test.mjs (facultatif en production, utile pour la maintenance)
```

Ne pas envoyer : `node_modules/`, `.env*` (sauf `.env.example`), `.vercel/`.

Message de commit suggéré : `Comptes clients avec confirmation e-mail Brevo`.

### 4. Redéployer sur Vercel

Le push sur la branche `main` déclenche normalement un déploiement automatique. Sinon : projet Vercel → **Deployments → Redeploy** (nécessaire aussi pour que les nouvelles variables d'environnement prennent effet).

Vercel détecte `package.json`, installe `@neondatabase/serverless`, sert `index.html` en statique et les fichiers `api/auth/*.js` comme fonctions serverless Node. Aucun réglage de build à changer (framework : Other, racine `./`).

### 5. Tester en production

1. Ouvrir https://yaourt-coco-nounangnon.vercel.app/ et vérifier que catalogue, panier, quiz et commande WhatsApp fonctionnent toujours sans compte.
2. Cliquer **Créer un compte**, s'inscrire avec une vraie adresse e-mail de test, un mot de passe d'au moins 8 caractères et un quartier.
3. Vérifier la réception de l'e-mail Brevo « Votre code de confirmation — Yaourt Coco Nounangnon » (expéditeur `legbageraldo23@gmail.com`), saisir le code à 6 chiffres.
4. Vérifier l'état connecté dans l'en-tête (« Bonjour, … » + Déconnexion) et le préremplissage du nom et du quartier dans « Vos coordonnées ».
5. Se déconnecter, se reconnecter avec le même e-mail et mot de passe.
6. Tester un code faux, un code expiré (après 15 minutes) et le bouton « Renvoyer le code ».
7. En cas d'erreur 500 sur `/api/auth/*`, vérifier d'abord que `DATABASE_URL` et `AUTH_SECRET` existent sur l'environnement Production, puis consulter les logs dans Vercel → projet → **Logs**.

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
