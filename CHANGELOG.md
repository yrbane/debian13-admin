# Changelog

Toutes les évolutions notables du projet sont consignées ici. Le projet suit [SemVer](https://semver.org/lang/fr/).

## 1.3.0 — 2026-12-07 · « Des journaux qui ont de la mémoire »

- **Correctif — historique limité à ~3 jours** : le cron quotidien `00-cleanup-caches` purgeait le journal à 200 Mo (`journalctl --vacuum-size=200M`), plus strictement que le quota journald (`SystemMaxUse=500M`), qui n'avait donc aucun effet. Avec WebSec qui remplit 80 % du journal, tous les services (ssh, fail2ban, apache…) ne gardaient qu'environ trois jours d'historique. La purge est supprimée : journald applique seul son quota.
- **Quota du journal système porté à 2 Go** (`SystemMaxUse`, constante `JOURNALD_SYSTEM_MAX_USE`).
- **Nouveau — journal dédié à WebSec** : nouvelle étape `websec_journal` qui place le service dans un namespace journald (`LogNamespace=websec`, drop-in `websec.service.d/journal.conf`) avec son propre quota de 2 Go (`/etc/systemd/journald@websec.conf`, constante `WEBSEC_JOURNAL_MAX_USE`). Une vague de scans ne peut plus évincer les logs ssh et fail2ban.
- **Changement de commande** : les logs WebSec se lisent désormais avec `journalctl --namespace=websec -u websec` ; `journalctl -u websec` seul ne montre plus que l'historique antérieur à la bascule. Le tableau de bord (`get_alerts_json`) lit les deux journaux (`--namespace=+websec`).
- **Mise à jour d'un serveur existant** : l'étape `websec_journal` s'applique au prochain lancement du script et redémarre WebSec une fois. Le quota système (`journald.conf.d/size-limit.conf`) et le cron `/etc/cron.daily/00-cleanup-caches` sont à redéployer à la main, leurs étapes étant déjà marquées faites.
- **Tests** : nouveau fichier `tests/journald.bats` (6 tests, 477 au total). **Documentation** : section de dépannage dans `docs/operations.md`.
- **Versionnage** : `SCRIPT_VERSION` passe de 1.2.6 à 1.3.0.

## 1.2.6 — 2026-12-07 · « Pas de fausse alerte sur commande »

- **Correctif — notification déclenchable à la demande** : un accès direct à `/errorpages/error.php?code=500` suffisait à envoyer un mail « erreur 500 » à l'administrateur. La page d'erreur (`error-page-webgl.php`) ne notifie plus que les vraies erreurs Apache, reconnues à la présence de `REDIRECT_STATUS`. Le paramètre `?code=` reste utilisable pour afficher la page (il sert à `lib/optimize.sh`).
- **Tests** : un test de plus dans `tests/templates.bats` (471 tests au total).
- **Mise à jour d'un serveur existant** : redéployer `templates/error-page-webgl.php` vers `/var/www/errorpages/error.php`.
- **Versionnage** : `SCRIPT_VERSION` passe de 1.2.5 à 1.2.6.

## 1.2.5 — 2026-12-07 · « La doc compte juste »

- **Documentation** : le site de documentation (`docs/index.html`) annonçait encore 465 tests ; il affiche désormais les 470 tests de la suite, comme le README depuis la 1.2.4.
- **Versionnage** : `SCRIPT_VERSION` passe de 1.2.4 à 1.2.5.

## 1.2.4 — 2026-12-07 · « Les bots bloqués ne font plus boucler Apache »

- **Correctif — boucle de redirections internes (AH00124)** : la règle de blocage des mauvais user-agents (`RewriteRule .* - [F,L]`) s'appliquait aussi à la redirection interne vers `ErrorDocument 403 /errorpages/error.php`. Chaque bot bloqué provoquait donc dix redirections internes, une erreur `AH00124` dans le journal et une réponse journalisée en 500 au lieu de 403. Les templates `vhost-https.conf.template` et `vhost-wildcard.conf.template` exemptent désormais `/errorpages/` (`RewriteCond %{REQUEST_URI} !^/errorpages/`) : les bots reçoivent toujours une 403, servie par la page d'erreur.
- **Correctif — page d'erreur appelée directement** : sans `REDIRECT_STATUS` (accès direct à `/errorpages/error.php`), les pages `error-page-webgl.php` et `error-page.php` répondaient 500, ce qui polluait les journaux et déclenchait une notification « erreur 500 » à l'administrateur. Le code par défaut est maintenant 404.
- **Tests** : nouveau fichier `tests/templates.bats` (5 tests) qui vérifie l'exemption `/errorpages/` dans tout template bloquant des user-agents et le code par défaut des pages d'erreur.
- **Mise à jour d'un serveur existant** : les vhosts déjà générés ne sont pas réécrits. Ajouter à la main la ligne `RewriteCond %{REQUEST_URI} !^/errorpages/` juste avant `RewriteCond %{HTTP_USER_AGENT} …` dans chaque vhost, puis `apachectl configtest && systemctl reload apache2`. Pour un vhost entièrement en reverse proxy (`ProxyPass /`), ajouter aussi `ProxyPass /errorpages/ !` avant celui-ci.
- **Versionnage** : création de ce `CHANGELOG.md` ; `SCRIPT_VERSION` passe de 1.2.3 à 1.2.4.
