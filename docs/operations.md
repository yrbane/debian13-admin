# Guide des operations

Operations courantes pour `debian13-server.sh` : monitoring, backup, clonage,
fleet, rollback, dashboard, notifications, reprise apres interruption.

## Reprise apres interruption (checkpoint/resume)

Le script enregistre chaque etape terminee dans `.install-progress`. Si
l'installation est interrompue (erreur, deconnexion SSH, reboot), le script
detecte automatiquement la progression et propose de reprendre.

### Fonctionnement

L'installation comporte 36 etapes reparties sur 4 fichiers :
- `install-base.sh` : 7 etapes (locales, hostname, SSH, LLMNR, UFW, GeoIP, Fail2ban)
- `install-web.sh` : 8 etapes (Apache/PHP, pages erreur, MariaDB, phpMyAdmin, Postfix, Certbot, VHosts, DNS)
- `install-devtools.sh` : 7 etapes (outils dev, Node.js, Rust, Python, Composer, Symfony, shell fun)
- `install-security.sh` : 13 etapes (ClamAV, rkhunter, Logwatch, alertes SSH, AIDE, ModSecurity, AppArmor, auditd, /tmp, sudo, sysctl, logrotate, bashrc)

Chaque etape est marquee comme terminee *apres* son execution complete. Si une
etape echoue a mi-parcours, elle sera entierement rejouee au prochain lancement.

### Commandes

```bash
# Relancer apres interruption (detecte et propose la reprise)
sudo ./debian13-server.sh

# Forcer une reinstallation complete
sudo ./debian13-server.sh --fresh
```

### Detection de changement de configuration

Le fichier `.install-progress` stocke un hash de la configuration (flags
`INSTALL_*`). Si la configuration a change entre deux executions, le script
avertit que certaines etapes ignorees pourraient devoir etre rejouees.

### Mode non-interactif

En mode `--noninteractive`, la reprise est automatique sans confirmation.

### Fichier de progression

Le fichier `.install-progress` est cree dans le repertoire du script. Il
contient les IDs des etapes completees :

```
# debian13-server progress
# started=2026-02-15T01:30:22+01:00
# config_hash=a3f7c8e9b2d1
main_apt_update
base_locales
base_hostname
base_ssh
...
```

Ce fichier est automatiquement supprime a la fin d'une installation reussie.

## Dashboard temps reel

Le dashboard est une page HTML avec auto-refresh (10s) qui interroge un
endpoint CGI bash retournant du JSON. Aucune dependance externe.

```bash
sudo ./debian13-server.sh --dashboard example.com
```

Securite :
- URL secrete : `https://example.com/dashboard-<hash>/`
- Restriction IP via `.htaccess` (variable `TRUSTED_IPS`)
- Le hash est derive du nom de domaine (MD5) ou configurable via `DASHBOARD_SECRET`

Metriques affichees :
- Systeme : hostname, load, CPU, uptime
- Memoire : utilisee/totale avec barre de progression
- Disque : utilisation avec seuils colores (vert/orange/rouge)
- Services : statut de chaque daemon (apache2, postfix, mariadb, fail2ban...)
- SSL : jours restants avant expiration
- Fail2ban : nombre d'IPs bannies (SSH + recidive)
- Postfix : taille de la file d'attente

## Monitoring proactif

Quatre checks independants, executables par cron :

| Check | Seuil par defaut | Description |
|-------|-----------------|-------------|
| `monitor_check_services` | — | Verifie que les services critiques tournent |
| `monitor_check_disk` | 85% | Alerte si le disque depasse le seuil |
| `monitor_check_ssl` | 14 jours | Alerte si un certificat expire bientot |
| `monitor_check_postfix` | 50 messages | Alerte si la file Postfix est saturee |

Deploiement du cron :
```bash
# Le script deploie automatiquement un cron de monitoring
# Personnaliser la liste des services :
MONITOR_SERVICES="apache2 postfix fail2ban ufw mariadb"
```

Quand un check echoue, `monitor_run_all()` envoie une notification
via tous les canaux configures (Slack, Telegram, Discord).

> **Silence quand tout va bien** — `monitor_run_all()` n'ecrit sur `stdout`
> (donc n'envoie un mail via cron) **que** s'il detecte au moins une alerte. Les
> runs sains sont traces dans journald (`journalctl -t server-monitor`) au lieu
> de generer un mail a chaque execution. Cela evite d'inonder la boite de
> l'administrateur.

## Notifications

Trois canaux independants. Chaque canal est optionnel : si la variable
n'est pas definie, la notification est silencieusement ignoree.

### Slack

```bash
# Dans debian13-server.conf :
SLACK_WEBHOOK="https://hooks.slack.com/services/T.../B.../xxx"
```

### Telegram

```bash
TELEGRAM_BOT_TOKEN="123456:ABC-DEF..."
TELEGRAM_CHAT_ID="-100123456789"
```

### Discord

```bash
DISCORD_WEBHOOK="https://discord.com/api/webhooks/123/xxx"
```

### Utilisation dans le code

```bash
# Un seul canal
notify_slack "Deploiement termine pour example.com"

# Tous les canaux configures
notify_all "ALERTE : disque plein sur $(hostname -f)"
```

## Snapshots & Rollback

### Fonctionnement

Un snapshot capture l'etat des fichiers de configuration :
- `domains.conf` (registre des domaines)
- VHosts Apache (`/etc/apache2/sites-available/*.conf`)
- Logrotate (`/etc/logrotate.d/apache-vhost-*`)
- Configuration par domaine (`domains.d/`)

Les donnees web, bases de donnees et certificats ne sont **pas** inclus
(trop volumineux — utiliser le backup complet pour ca).

### Snapshot automatique

Un snapshot est cree automatiquement avant `--domain-add` et `--domain-remove`.
Le label contient l'operation et le domaine concerne.

### Commandes

```bash
# Lister les snapshots
sudo ./debian13-server.sh --snapshot-list

# Restaurer un snapshot
sudo ./debian13-server.sh --rollback 20260214-153000-before-domain-add
```

Les snapshots sont stockes dans `/var/lib/debian13-snapshots/`.

## Backup

### Backup local

```bash
sudo ./debian13-server.sh --backup
```

Sauvegarde dans `/root/backups/` :
- Fichiers de configuration (/etc/apache2, /etc/postfix, etc.)
- Cles DKIM
- Dump MariaDB (toutes les bases)
- Crontab

### Backup distant

Configuration :
```bash
backup_remote_config "backup.example.com" "/data/backups" "22"
```

Chiffrement + envoi :
```bash
GPG_RECIPIENT="admin@example.com"
backup_remote_encrypt "/root/backups/archive.tar.gz"
backup_remote_rsync "/root/backups"
```

Pipeline typique : `backup local → chiffrement GPG → rsync SSH → serveur distant`.

## Clonage serveur

Dupliquer la configuration complete vers un nouveau serveur.

### Etape 1 : Generer la cle SSH

```bash
sudo ./debian13-server.sh --clone-keygen
# Affiche la cle publique a copier sur le serveur cible
```

### Etape 2 : Copier la cle sur la cible

```bash
ssh-copy-id -i /root/.ssh/clone_rsa.pub root@10.0.0.2
```

### Etape 3 : Synchroniser

```bash
sudo ./debian13-server.sh --clone 10.0.0.2
# Ou avec un port SSH custom :
sudo ./debian13-server.sh --clone 10.0.0.2 2222
```

Ce qui est synchronise :
- Scripts et configuration (`/root/scripts/`)
- Cles DKIM et tables OpenDKIM
- VHosts Apache
- Fichiers web (`/var/www/`)
- Certificats Let's Encrypt
- Logrotate
- Configuration par domaine (`domains.d/`)

Ce qui n'est **pas** synchronise :
- Bases MariaDB (utiliser `mysqldump` separement)
- Hostname et IP (a reconfigurer sur la cible)
- Cles SSH du serveur (`/etc/ssh/ssh_host_*`)

### Etape 4 : Verifier la cible

```bash
ssh root@10.0.0.2 '/root/scripts/debian13-server.sh --audit'
```

## Fleet (multi-serveurs)

Gerer plusieurs serveurs depuis un point central.

### Inventaire

```bash
# Ajouter des serveurs
sudo ./debian13-server.sh --fleet-add web1 10.0.0.2
sudo ./debian13-server.sh --fleet-add web2 10.0.0.3 2222   # port custom

# Lister
sudo ./debian13-server.sh --fleet-list

# Retirer
sudo ./debian13-server.sh --fleet-remove web1
```

Format du fichier `fleet.conf` :
```
web1:10.0.0.2:22
web2:10.0.0.3:2222
```

### Operations

```bash
# Statut de tous les serveurs (uptime)
sudo ./debian13-server.sh --fleet-status

# Executer une commande sur tous les serveurs
sudo ./debian13-server.sh --fleet-exec "apt-get update -y && apt-get upgrade -y"

# Synchroniser la config (clone vers tous les serveurs)
sudo ./debian13-server.sh --fleet-sync
```

L'execution est sequentielle (pas de parallelisme) pour simplifier
la lecture des logs. Un serveur injoignable (ConnectTimeout=5s) ne
bloque pas les suivants.

## Audit HTML

Generer un rapport d'audit au format HTML (auto-contenu, CSS inline).

```bash
sudo ./debian13-server.sh --audit-html /tmp/rapport.html
```

Le rapport contient les memes checks que `--audit` mais dans un format
visuellement structure : sections, icones ok/warn/fail, resume final.

## Structured logging

Activer les logs JSON (NDJSON) en plus des logs console :

```bash
STRUCTURED_LOG="/var/log/debian13-server.json"
```

Format de sortie :
```json
{"ts":"2026-02-14T15:30:00+01:00","level":"info","msg":"Domaine ajouté","domain":"example.com"}
```

Compatible avec `jq`, Loki, Elasticsearch, ou tout pipeline JSON.

## Dry-run

Simuler les actions sans modifier le systeme :

```bash
sudo ./debian13-server.sh --dry-run --domain-add example.com
```

Les commandes enrobees par `dry_run_wrap()` affichent `[DRY-RUN] commande`
au lieu d'etre executees.

## Hooks

Etendre le comportement sans modifier le code source.

### Creation d'un hook

```bash
mkdir -p /root/scripts/hooks.d

cat > /root/scripts/hooks.d/post-domain-add-notify.sh <<'EOF'
#!/bin/bash
# Notifier apres ajout d'un domaine
curl -s -X POST https://hooks.slack.com/services/T.../B.../xxx \
  -d "{\"text\":\"Nouveau domaine: $1\"}"
EOF

chmod +x /root/scripts/hooks.d/post-domain-add-notify.sh
```

### Evenements disponibles

| Evenement | Declencheur | Arguments |
|-----------|-------------|-----------|
| `pre-install` | Avant l'installation | — |
| `post-install` | Apres l'installation | — |
| `pre-domain-add` | Avant `--domain-add` | domaine |
| `post-domain-add` | Apres `--domain-add` | domaine |
| `pre-domain-remove` | Avant `--domain-remove` | domaine |
| `post-domain-remove` | Apres `--domain-remove` | domaine |
| `pre-backup` | Avant `--backup` | — |
| `post-backup` | Apres `--backup` | — |

### Convention de nommage

```
hooks.d/<evenement>-<nom>.sh
```

Exemples :
- `post-install-slack.sh`
- `pre-backup-db-dump.sh`
- `post-domain-add-cloudflare.sh`

Les hooks sont executes dans l'ordre alphabetique. Un hook qui echoue
(code retour != 0) affiche un warning mais ne bloque pas le script principal.

## TUI (interface texte)

Le systeme detecte automatiquement le backend disponible :
1. **whiptail** (installe par defaut sur Debian) — boites de dialogue ncurses
2. **dialog** — alternative si whiptail absent
3. **Texte pur** — fallback universel (read/echo)

Les fonctions TUI disponibles :

| Fonction | Description |
|----------|-------------|
| `tui_yesno "Question ?"` | Oui/Non |
| `tui_input "Prompt" "Titre" "defaut"` | Saisie texte |
| `tui_menu "Choix" "Titre" tag1 desc1 tag2 desc2` | Menu selection unique |
| `tui_checklist "Choix" "Titre" tag1 desc1 on tag2 desc2 off` | Multi-selection |
| `tui_msg "Message" "Titre"` | Boite de message |

## Depannage courant

### Mails bloques dans la file Postfix (`Host not found, try again`)

Postfix tourne chroote (`/var/spool/postfix`) et s'appuie sur une copie de
`/etc/resolv.conf` dans le chroot. Au boot, s'il demarre **avant** que
`systemd-resolved` ait peuple le resolveur, la copie chroot se retrouve sans
`nameserver` : plus aucune resolution MX externe → tout le courrier sortant part
en `deferred` et la file grossit.

Correctif durable applique par le script (drop-in systemd
`postfix@-.service.d/chroot-resolv.conf`) : Postfix est ordonne **apres**
`systemd-resolved`/`network-online`, et recopie `/etc/resolv.conf` dans le
chroot a chaque demarrage. Depannage manuel :

```bash
# Verifier le resolveur du chroot
grep nameserver /var/spool/postfix/etc/resolv.conf   # doit contenir un serveur

# Reparer + relancer la file
cp -fL /etc/resolv.conf /var/spool/postfix/etc/resolv.conf
systemctl reload postfix
postqueue -f          # relance la remise
postqueue -p | tail   # verifier que la file se vide
```

À noter aussi : `root@<domaine>` doit etre local — `mydestination` doit inclure
le FQDN, et un alias `root:` (dans `/etc/aliases`) evite les rebonds. Un
`server-monitor` qui alerte sur une file pleine tout en ecrivant lui-meme dans
la file cree une boucle d'amplification.

### Un domaine redirige vers un autre (derriere WebSec)

Symptome : `domaineA` redirige vers `domaineB`, page parking invisible. Cause
habituelle : le vhost `:8443` du nouveau domaine a garde `SSLEngine On` alors
que WebSec parle en HTTP nu au backend — ce vhost SSL devient le vhost par
defaut du port et intercepte tout. Verifier :

```bash
# Aucun vhost :8443 actif ne doit contenir SSLEngine (WebSec gere le TLS)
grep -l SSLEngine /etc/apache2/sites-enabled/*.conf
# Le cas echeant, retirer SSLEngine/SSLCertificate du vhost, puis :
apachectl configtest && systemctl reload apache2 && systemctl restart websec
```

Le 301 etant « Moved Permanently », **vider le cache du navigateur** apres
correction. `--domain-add` gere ce retrait automatiquement (etape 8b).

### Site injoignable en IPv6

WebSec doit ecouter en **dual-stack** : `ss -tlnp | grep ':443'` doit montrer
`*:443` (et non `0.0.0.0:443`). Les domaines publiant des `AAAA`, un WebSec
lie a l'IPv4 seule ferait echouer les connexions IPv6.

### Les journaux ne remontent qu'a quelques jours

journald gere seul sa retention : `SystemMaxUse=2G` pour le journal systeme
(`/etc/systemd/journald.conf.d/size-limit.conf`), sans purge par cron. WebSec,
tres bavard (une ligne par requete bloquee), ecrit dans un **journal dedie**
(namespace `websec`, quota `2G` dans `/etc/systemd/journald@websec.conf`) pour
ne pas evincer les logs ssh et fail2ban.

```bash
# Logs WebSec (journal dedie)
journalctl --namespace=websec -u websec -f
# Journal systeme + WebSec entrelaces
journalctl --namespace=+websec -u fail2ban -u websec --since "-1 hour"
# Occupation de chaque journal
journalctl --disk-usage; journalctl --namespace=websec --disk-usage
```

Sur un serveur installe avant la 1.3.0, l'etape `websec_journal` s'applique au
prochain lancement du script (WebSec est redemarre une fois). Le quota systeme
et le cron `/etc/cron.daily/00-cleanup-caches` sont a redeployer a la main.
