KIVUSHIELD AUDIT — MVP 1.0
================================

CONTENU
- server.js : serveur Node.js, API, authentification, contrôles et IA Gemini.
- public/ : interface web/PWA.
- package.json : dépendances et commandes.
- .env.example : modèle de configuration.
- data/store.json : créé automatiquement au premier lancement (données locales).

IMPORTANT — LIMITES DE CE MVP
Ce ZIP est une base de départ fonctionnelle, pas un produit certifié ni un scanner complet.
Le contrôle réseau effectue uniquement une requête HTTP GET vers la racine de la cible autorisée et vérifie quelques en-têtes. Il ne fait pas de scan de ports, d'exploitation, de brute force, d'énumération massive ni de test destructif.
Les adresses IP privées/réservées sont bloquées. Pour un laboratoire local (Juice Shop/DVWA), créez un environnement de test séparé et adaptez le code après revue technique.
Le Kill Switch empêche de nouveaux lancements côté interface; ce MVP n'a pas de file de scans parallèles persistants.
Les exports JSON sont disponibles par l'interface après authentification. Pour production, ajouter un stockage d'export protégé par session, PDF, SSE/WebSocket, PostgreSQL, chiffrement et sauvegardes.
La preuve d'accord est une référence saisie par l'auditeur : conservez le document réel séparément dans votre dossier sécurisé.

INSTALLATION SERVEUR
1. Installer Node.js 20 ou supérieur sur un serveur.
2. Décompresser le ZIP.
3. Dans le dossier du projet : npm install
4. Copier .env.example vers .env
5. Modifier impérativement SESSION_SECRET et ADMIN_PASSWORD.
   SESSION_SECRET : chaîne aléatoire d'au moins 32 caractères.
   ADMIN_PASSWORD : mot de passe provisoire fort. Il sera demandé à la première connexion.
6. Démarrer : npm start
7. Ouvrir https://votre-domaine/ après configuration d'un reverse proxy HTTPS.

ACCÈS ADMINISTRATEUR
- Cliquez cinq fois sur le logo KivuShield Audit pour faire réapparaître la zone de connexion si elle est masquée.
- Le mot de passe initial est la valeur que VOUS définissez dans ADMIN_PASSWORD du fichier .env.
- Valeur provisoire suggérée pour le premier démarrage : ChangeMe-Immediately-2026!
- Changez-la immédiatement dans .env avant toute exposition publique; le premier login demande aussi un nouveau mot de passe applicatif.
- Ne partagez jamais le fichier .env et ne le téléversez jamais dans GitHub.
- Si vous modifiez ADMIN_PASSWORD après la création de data/store.json, le hash déjà enregistré reste prioritaire. Pour réinitialiser en environnement neuf, arrêtez le serveur, sauvegardez puis supprimez data/store.json et redémarrez. Cela efface les missions et résultats locaux.

GEMINI — CLÉ API OFFICIELLE
1. Ouvrir Google AI Studio : https://aistudio.google.com/app/apikey
2. Se connecter à son compte Google et créer une clé API.
3. Copier la clé dans .env : GEMINI_API_KEY=VOTRE_CLE
4. Redémarrer le serveur.
La clé reste côté serveur. Ne la mettez jamais dans public/app.js, index.html, le navigateur, une capture d'écran ou un message public.
Le modèle par défaut est configuré par GEMINI_MODEL dans .env.

SÉCURITÉ AVANT PRODUCTION
- Utiliser HTTPS obligatoire et un pare-feu.
- Définir SESSION_SECRET long et unique; changer le mot de passe provisoire.
- Limiter l'accès réseau à l'espace administrateur.
- Mettre en place sauvegardes chiffrées, contrôle d'accès au serveur et rotation des secrets.
- Les données locales JSON ne remplacent pas PostgreSQL/chiffrement au repos.
- Tester uniquement les domaines dont l'autorisation écrite est valide et dont le périmètre est exact.
- Faire auditer le code et ajouter tests automatisés avant usage professionnel.

DÉPLOIEMENT
Le serveur écoute sur PORT (3000 par défaut) et sur 0.0.0.0.
Configurer le reverse proxy (Nginx/Caddy/Render/Railway ou équivalent) pour transmettre le trafic HTTPS vers le port de l'application.
Ne jamais exposer directement le port applicatif sans protection TLS et règles réseau.

LICENCE
Code de démarrage fourni pour adaptation et revue. L'utilisateur reste responsable des autorisations et de la conformité de chaque mission.
