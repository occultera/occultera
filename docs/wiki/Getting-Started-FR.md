# Premiers pas : de la démo à votre premier rapport réel

[English](Getting-Started) · [Türkçe](Getting-Started-TR) · [Español](Getting-Started-ES) · **Français** · [Deutsch](Getting-Started-DE)

**Pour :** toute personne qui installe l’outil pour la première fois. **Objectif :** un rapport issu de votre propre
Wazuh, que vous avez vérifié champ par champ. Comptez 10 minutes pour la démo et 30 à 60 minutes pour la connexion
réelle.

Commencez par la démo. Elle montre chaque page avec des données synthétiques ; vous saurez ainsi à quoi ressemble
une installation saine avant que votre propre Wazuh, vos certificats et vos comptes n’entrent en jeu.

## Prérequis

| Quoi | Démo | Wazuh réel |
|---|---|---|
| Docker avec Compose | oui | oui (ou Kubernetes : [Kubernetes](Kubernetes) (en anglais)) |
| Wazuh Indexer joignable sur le port 9200 | – | oui |
| API du serveur Wazuh joignable sur le port 55000 | – | facultatif ; sans elle, pas d’état des agents et des daemons, pas d’informations sur les règles ni de logtest |
| Un modèle capable d’appeler des outils (fonctions) | – (`mock`) | oui : hébergé ou local |
| Le fichier de l’autorité de certification (CA) racine de Wazuh | – | oui, sauf si les certificats sont reconnus publiquement |

## Étape 1 — Démarrer la démo

```sh
git clone https://github.com/occultera/occultera.git
cd occultera
cp .env.demo .env
docker compose up -d --build
```

**Résultat attendu :** `docker compose ps` indique que `occultera` est en cours d’exécution, puis, après une
trentaine de secondes, healthy. `curl -fsS http://127.0.0.1:8080/healthz` répond avec HTTP 200.

**Sinon :** `docker compose logs occultera` en donne la raison. La plus fréquente est un `.env` copié depuis
`.env.example` auquel on a ajouté `WDT_DEMO=true` au-dessus d’une autre ligne `WDT_DEMO=` ; c’est la dernière ligne
qui l’emporte. Utilisez `.env.demo` tel quel.

## Étape 2 — Se connecter

Ouvrez <http://127.0.0.1:8080> et connectez-vous avec `demo-password-change-me` (le `APP_PASSWORD` de `.env.demo`).

**Résultat attendu :** le tableau de bord **Vue d’ensemble** : chiffres clés avec courbes de tendance, graphique du
volume d’alertes, bandeau des tactiques ATT&CK et file de travail avec un rapport terminé, des questions ouvertes et
des recommandations en attente. La démo comporte deux sources racontant la même histoire : **Demo Wazuh** (4.x,
affichée en premier) et **Demo Wazuh 5.0 (preview)** — Wazuh 5.x en mode test ; passez de l’une à l’autre avec les
tuiles d’environnement.

**Sinon :** si la connexion vous ramène à la page de connexion, `COOKIE_SECURE=true` est actif sur du HTTP non
chiffré. `.env.demo` le met à `false` ; vérifiez que vous ne l’avez pas modifié.

## Étape 3 — Lancer une exécution sur les données de démo

Cliquez sur **Lancer la vérification** sur le tableau de bord (en haut à droite) ou sur la page **Rapports** de
l’environnement, dans la barre latérale.

**Résultat attendu :** le bouton affiche *En cours…*, puis *Terminé — ouvrir le rapport*. La démo utilise le
fournisseur `mock` : il rédige un rapport factice sans appeler de modèle, si bien que l’exécution prend quelques
secondes et ne coûte rien.

## Étape 4 — Lire le rapport et les recommandations

1. Ouvrez le rapport. De haut en bas : résumé, infrastructure, constats, questions de l’assistant, puis la section
   **Données** marquée *requêtes déterministes — indépendantes de l’IA*.
2. Dans le rapport, répondez à la question sous **Questions de l’assistant** et cliquez sur **Envoyer**.
3. Ouvrez **Recommandations** et prenez une décision sur un constat (par exemple *Bruit connu (référence)*).
4. Ouvrez **Base de connaissances** et vérifiez que votre réponse et votre décision y sont bien enregistrées.

Chacune de ces pages est décrite dans le [User guide](User-Guide) (en anglais). Pour essayer un vrai modèle sur les
mêmes données synthétiques, renseignez les variables `LLM_*` dans `.env` et relancez `docker compose up -d`.

## Étape 5 — Créer les comptes Wazuh en lecture seule

N’utilisez pas d’identifiants administrateur. Créez les deux comptes avec les commandes de
[docs/permissions.md](https://github.com/occultera/occultera/blob/main/docs/permissions.md) (en anglais) :

| Compte | Où | Droits |
|---|---|---|
| `daily-triage` | Indexer | lire `wazuh-alerts-*` et `wazuh-states-vulnerabilities-*` ; tous les droits sur `daily-triage-*` (ses propres données) |
| `daily-triage` | API Wazuh (facultatif) | lire les agents, l’état du manager, l’état du cluster et les fichiers de règles ; exécuter logtest |

**Résultat attendu :** la vérification à la fin du bloc Indexer renvoie un nombre :

```sh
curl -sS --cacert root-ca.pem -u 'daily-triage:PASSWORD' "https://<indexer>:9200/wazuh-alerts-*/_count"
```

**Sinon :** `401` signifie un mot de passe erroné ou un mappage de rôle manquant. `403` signifie qu’une permission
sur l’index manque. Avec wazuh-docker et wazuh-kubernetes, les utilisateurs créés via l’API REST peuvent être
écrasés lorsque `securityadmin` recharge les fichiers YAML ; ajoutez-les aussi dans ces fichiers (le document sur les
permissions explique comment).

## Étape 6 — Raccorder l’installation à votre Wazuh et tester les connexions

Abandonnez la configuration de démo et repartez du fichier d’exemple :

```sh
cp .env.example .env
openssl rand -hex 32          # use the output as APP_SECRET
mkdir -p config/certs
cp /path/to/root-ca.pem config/certs/root-ca.pem
vi .env
```

Le `.env` minimal pour un environnement se trouve dans [Installation](Installation) (en anglais, section A2) ;
toutes les variables sont dans [Configuration](Configuration) (en anglais). Ensuite :

```sh
docker compose up -d
docker compose exec occultera python -m app.check
```

`python -m app.check` teste l’Indexer (alertes, vulnérabilités, index propres à l’application), l’API Wazuh, les
éventuelles sources supplémentaires et le modèle, sans lancer d’exécution. `--no-llm` saute l’appel au modèle. Le
même test correspond au bouton **Tester les connexions** de la page **Rapports** de l’environnement.

**Résultat attendu :** toutes les vérifications réussissent. Corrigez ce qui échoue avant de continuer : une
exécution sur une connexion qui ne fonctionne qu’à moitié produit un rapport avec des angles morts.

**Sinon :** voir [Troubleshooting](Troubleshooting) (en anglais). Les causes fréquentes sont le fichier de CA (le
chemin dans le conteneur est `/app/config/certs/…`), un mot de passe d’API qui ne respecte pas la politique de mots
de passe de Wazuh, et un conteneur qui refuse de démarrer en mode production. La ligne de log nomme la variable.

## Étape 7 — Première exécution réelle

Cliquez sur **Lancer la vérification**. Sans rapport antérieur, la fenêtre correspond au minimum configuré
(`window_min_hours`) ; à partir de la deuxième exécution, elle va « depuis la dernière exécution réussie ».

**Résultat attendu :** un rapport en quelques minutes. La durée dépend du modèle et de `max_tool_steps`.

## Étape 8 — Vérifier le rapport avant de s’y fier

| Où regarder | Ce qui doit apparaître | Sinon |
|---|---|---|
| Fenêtre | la période attendue | une exécution échouée ne fait pas avancer la fenêtre ; la suivante part de la dernière exécution réussie |
| Infrastructure | état de l’indexer, disque, agents, daemons | des champs agents et daemons vides signifient que l’API Wazuh n’est pas configurée ou n’a pas les droits |
| Répartition par niveau, Règles les plus fréquentes | des chiffres qui correspondent à votre tableau de bord Wazuh pour la même période | vérifiez `alerts_index` et le fuseau horaire (`TZ`) |
| Erreurs de collecte (angles morts) | aucune | chaque entrée est une requête qui a échoué ; la section concernée est vide, pas « rien à signaler » |
| Constats | chacun avec des éléments de preuve et une étiquette | un rapport qui ne liste que des indicateurs d’état signifie que le modèle a échoué ; le résumé le précise |
| Appels d’outils de l’IA | un nombre supérieur à zéro | zéro appel signifie généralement que le modèle ne prend pas en charge l’appel d’outils |

Refaites ensuite les trois mêmes gestes que dans la démo : décidez d’un constat, répondez à une question et
retrouvez les deux dans la base de connaissances. L’exécution suivante les lit.

## Pour aller plus loin

- Avant la mise en production : [Security checklist](Security-Checklist) (en anglais).
- Ce qui est envoyé au modèle, et ce qui ne l’est pas : [Privacy](Privacy), [Security model](Security-Model) (en anglais).
- Alertes urgentes entre deux passes d’IA : [Watch](Watch) (en anglais).
- Plusieurs Wazuh : [Installation](Installation) (A3) et [Configuration](Configuration) (en anglais).

*S’applique à 0.21.0 · étapes 2 à 4 de la démo exécutées sur le code 0.19.0 (étape 1 sur 0.15.0), étapes 5 à 8 vérifiées par rapport au code 0.18.0 · 2026-11-30*

---

[English](Getting-Started) · [Türkçe](Getting-Started-TR) · [Español](Getting-Started-ES) · **Français** · [Deutsch](Getting-Started-DE)
