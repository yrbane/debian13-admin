#!/usr/bin/env bash
# lib/install-base.sh — Locales, hostname, SSH, UFW, GeoIP, Fail2ban
# Sourcé par debian13-server.sh — Dépend de: lib/core.sh, lib/constants.sh, lib/helpers.sh, lib/config.sh
#
# Couche fondation du serveur : tout ce qui doit être configuré avant les
# services applicatifs (Apache, MariaDB, etc.). L'ordre d'exécution suit
# une logique de dépendances :
#
#   1) Locales/hostname  → identité du serveur (nécessaire pour les certificats)
#   2) SSH hardening     → premier rempart, à sécuriser immédiatement
#   2b) LLMNR/mDNS off  → fermer les protocoles de découverte inutiles sur un serveur
#   3) UFW + GeoIP       → périmètre réseau (deny-all + whitelist explicite)
#   4) Fail2ban          → détection/réponse aux attaques brute-force
#
# Philosophie sécurité :
#   On applique le principe de moindre privilège à chaque couche. Un attaquant
#   qui franchit Fail2ban se heurte à UFW, puis à SSH key-only, puis à
#   l'absence de root login. La défense en profondeur est cumulative.

# ---------------------------------- 1) Locales & hostname ------------------------------
# On active fr_FR.UTF-8 + les variantes ISO pour la compatibilité avec certains
# outils système (cron, logwatch) qui formatent les dates en locale C ou ISO.

install_locales() {
  section "Locales fr_FR"
  apt_install locales tzdata
  sed -i 's/^# *fr_FR.UTF-8 UTF-8/fr_FR.UTF-8 UTF-8/' /etc/locale.gen
  add_line_if_missing '^fr_FR ISO-8859-1' 'fr_FR ISO-8859-1' /etc/locale.gen
  add_line_if_missing '^fr_FR@euro ISO-8859-15' 'fr_FR@euro ISO-8859-15' /etc/locale.gen
  locale-gen | tee -a "$LOG_FILE"
  update-locale LANG=fr_FR.UTF-8 LANGUAGE=fr_FR:fr LC_TIME=fr_FR.UTF-8 LC_NUMERIC=fr_FR.UTF-8 LC_MONETARY=fr_FR.UTF-8 LC_PAPER=fr_FR.UTF-8 LC_MEASUREMENT=fr_FR.UTF-8
  timedatectl set-timezone "$TIMEZONE" || true
  log "Locales fr_FR et timezone configurées."
}

install_hostname() {
  section "Hostname & /etc/hosts"
  hostnamectl set-hostname "$HOSTNAME_FQDN"
  if ! grep -q "$HOSTNAME_FQDN" /etc/hosts; then
    backup_file /etc/hosts
    IP4=$(hostname -I | awk '{print $1}')
    # Supprimer l'ancienne entrée de l'IP si présente, puis ajouter
    sed -i "/^${IP4}\s/d" /etc/hosts
    # S'assurer que 127.0.0.1 localhost et ::1 localhost existent
    grep -q "^127\.0\.0\.1\s" /etc/hosts || echo "127.0.0.1   localhost" >> /etc/hosts
    grep -q "^::1\s" /etc/hosts || echo "::1         localhost ip6-localhost ip6-loopback" >> /etc/hosts
    echo "${IP4}   ${HOSTNAME_FQDN} ${HOSTNAME_FQDN%%.*}" >> /etc/hosts
  fi
  log "Hostname défini sur ${HOSTNAME_FQDN}"
}

# ---- Exécution ----
if $INSTALL_LOCALES && step_needed "base_locales"; then
  install_locales
  mark_done "base_locales"
elif $INSTALL_LOCALES; then
  log "base_locales (deja fait)"
fi
if step_needed "base_hostname"; then
  install_hostname
  mark_done "base_hostname"
else
  log "base_hostname (deja fait)"
fi

# ---------------------------------- 2) SSH durci --------------------------------------
# Stratégie SSH :
#   - Authentification par clé uniquement (pas de mot de passe, pas de keyboard-interactive)
#   - Port non standard (défaut 65222) → réduit le bruit des scans automatisés de 90%+
#   - Algorithmes post-quantiques : sntrup761x25519-sha512 protège contre les attaques
#     "store now, decrypt later" où un adversaire enregistre le trafic chiffré aujourd'hui
#     pour le déchiffrer quand des ordinateurs quantiques seront disponibles
#   - AllowUsers restreint l'accès à un seul compte (ADMIN_USER)
#   - PermitRootLogin=no + nettoyage des clés root → même si root avait des clés,
#     elles deviennent inutilisables (défense en profondeur)
#   - LoginGraceTime=20s + MaxAuthTries=3 → limite l'exposition pendant l'auth
if $INSTALL_SSH_HARDEN; then
  if step_needed "base_ssh"; then
    section "SSH durci (clé uniquement) + port ${SSH_PORT}"
  apt_install openssh-server
  backup_file ${SSHD_CONFIG}
  cat >${SSHD_CONFIG} <<EOF
Include ${SSHD_CONFIG}.d/*.conf
Port ${SSH_PORT}
AddressFamily any
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
AllowUsers ${ADMIN_USER}
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
Ciphers ${SSH_CIPHERS}
MACs ${SSH_MACS}
# Post-quantum hybrid (protection contre "store now, decrypt later")
KexAlgorithms ${SSH_KEX}
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 20
MaxAuthTries 3
MaxSessions 3
MaxStartups 3:50:10
X11Forwarding no
# LogLevel VERBOSE : journalise les empreintes de clés présentées (utile pour audit)
LogLevel VERBOSE
# Bannière légale (affichée avant l'authentification)
Banner /etc/issue.net
UsePAM yes
Subsystem sftp  /usr/lib/openssh/sftp-server
EOF

  # Bannière légale SSH (dissuasion + conformité)
  cat > /etc/issue.net <<'BANNER'
*******************************************************************
*  Acces reserve aux utilisateurs autorises.                      *
*  Toute activite est journalisee et surveillee.                  *
*  Les acces non autorises seront poursuivis.                     *
*******************************************************************
BANNER

  systemctl restart ssh || systemctl reload ssh
  warn "Garde une session SSH ouverte lors du changement de port ! Nouvelle connexion : ssh -p ${SSH_PORT} ${ADMIN_USER}@${HOSTNAME_FQDN}"

  # Nettoyer /root/.ssh/authorized_keys (PermitRootLogin=no rend ces clés inutiles)
  if [[ -f /root/.ssh/authorized_keys ]] && [[ -s /root/.ssh/authorized_keys ]]; then
    backup_file /root/.ssh/authorized_keys
    > /root/.ssh/authorized_keys
    log "Clés SSH de root nettoyées (PermitRootLogin=no, clés inutiles)"
  fi
    mark_done "base_ssh"
  else
    log "base_ssh (deja fait)"
  fi
fi

# ---------------------------------- 2b) Désactiver LLMNR/mDNS -------------------------
# LLMNR (Link-Local Multicast Name Resolution, port 5355) et mDNS (port 5353)
# sont des protocoles de découverte réseau pour les postes de travail.
# Sur un serveur dédié, ils n'ont aucune utilité et offrent une surface d'attaque
# supplémentaire (empoisonnement de noms, rebinding DNS). On les désactive via
# un drop-in systemd-resolved (priorité 90 = après les réglages par défaut).
if step_needed "base_llmnr"; then
  section "Désactivation LLMNR/mDNS"
  mkdir -p "${RESOLVED_DROPIN_DIR}"
  cat > "${RESOLVED_DROPIN_DIR}/90-no-llmnr.conf" <<'EOF'
[Resolve]
LLMNR=no
MulticastDNS=no
EOF
  systemctl restart systemd-resolved 2>/dev/null || true
  log "LLMNR et mDNS désactivés (port 5355 fermé)"
  mark_done "base_llmnr"
else
  log "base_llmnr (deja fait)"
fi

# ---------------------------------- 3) UFW --------------------------------------------
# Politique : deny-all par défaut + whitelist explicite des ports nécessaires.
# On n'ouvre que SSH (port custom), HTTP (80, nécessaire pour ACME HTTP-01)
# et HTTPS (443). Tout le reste est silencieusement droppé.
#
# L'egress filtering (optionnel) restreint aussi les connexions sortantes :
# seuls DNS (53), HTTP/HTTPS (80/443), SMTP (25/587), NTP (123) sont autorisés.
# Cela empêche un processus compromis de communiquer avec un C2 sur un port exotique.
if $INSTALL_UFW; then
  if step_needed "base_ufw"; then
    section "Pare-feu UFW"
    apt_install ufw
    ufw default deny incoming
    ufw default allow outgoing
    # Rate limiting SSH : max 6 connexions / 30s par IP (anti brute-force niveau kernel)
    ufw limit "${SSH_PORT}/tcp" comment "SSH (rate-limited)"
    ufw allow 80/tcp comment "HTTP"
    ufw allow 443/tcp comment "HTTPS"
    yes | ufw enable || true
    ufw status verbose
    log "UFW activé. Ports ouverts: ${SSH_PORT}/80/443."

    # Filtrage egress (recommandé en production — empêche un processus compromis
    # de contacter un C2 sur un port exotique)
    if ${EGRESS_FILTER:-false}; then
      deploy_egress_rules
      log "Egress filter activé (whitelist DNS/HTTP/SMTP/NTP uniquement)"
    else
      warn "Egress filter désactivé (EGRESS_FILTER=false) — recommandé en production"
      note "Pour activer : EGRESS_FILTER=true dans le .conf et relancer"
    fi
    mark_done "base_ufw"
  else
    log "base_ufw (deja fait)"
  fi
fi

# ---------------------------------- 3b) GeoIP Block ------------------------------------
# Principe : un serveur européen recevant 0% de trafic légitime depuis certaines
# zones géographiques peut bloquer ces plages IP au niveau kernel (ipset + iptables).
# Résultat typique : -70% de bruit dans les logs, -90% de scans automatisés.
#
# Implémentation :
#   - ipset hash:net stocke efficacement des milliers de CIDR en mémoire kernel
#   - La règle iptables (via ufw before.rules) droppe AVANT la table NAT → zéro overhead
#   - Le swap atomique (create new → populate → swap → destroy old) évite tout downtime
#   - Mise à jour hebdomadaire via cron (les plages IP changent, ipdeny.com les publie)
#
# Attention : ce blocage est géographique, pas chirurgical. Si vous avez des
# utilisateurs légitimes dans ces zones, désactivez GEOIP_BLOCK dans le .conf.
if $GEOIP_BLOCK && $INSTALL_UFW; then
  if step_needed "base_geoip"; then
    section "Blocage GeoIP (${GEOIP_COUNTRY_COUNT} pays : Asie + Afrique)"

  # Préférer nftables (moderne) avec fallback ipset (legacy)
  geoip_backend="ipset"
  if command -v nft >/dev/null 2>&1; then
    geoip_backend="nftables"
    log "GeoIP: utilisation de nftables (natif)"
  else
    apt_install ipset
    log "GeoIP: utilisation de ipset (legacy)"
  fi

  if [[ "$geoip_backend" == "nftables" ]]; then
    # Créer la table et le set nftables
    nft add table inet geoip 2>/dev/null || true
    nft add set inet geoip blocked '{ type ipv4_addr; flags interval; }' 2>/dev/null || true
    nft add chain inet geoip input '{ type filter hook input priority -10; policy accept; }' 2>/dev/null || true
    nft add rule inet geoip input ip saddr @blocked drop 2>/dev/null || true
  else
    ipset list geoip_blocked >/dev/null 2>&1 || ipset create geoip_blocked hash:net
  fi

  # Script de mise à jour des IPs bloquées (supporte les deux backends)
  cat > /usr/local/bin/geoip-update.sh << 'GEOIPSCRIPT'
#!/bin/bash
CURL_TIMEOUT=10
# Mise à jour des IPs bloquées par pays (Asie + Afrique)

AFRICA="dz ao bj bw bf bi cv cm cf td km cg cd ci dj eg gq er sz et ga gm gh gn gw ke ls lr ly mg mw ml mr mu ma mz na ne ng rw st sn sc sl so za ss sd tz tg tn ug zm zw"
ASIA="af am az bh bd bt bn kh cn ge in id ir iq il jo kz kw kg la lb my mv mn mm np kp om pk ps ph qa ru sa sg kr lk sy tw tj th tl tr tm ae uz vn ye"
COUNTRIES="$AFRICA $ASIA"

# Collecter toutes les plages
TMPFILE=$(mktemp)
for country in $COUNTRIES; do
  url="https://www.ipdeny.com/ipblocks/data/countries/${country}.zone"
  curl -sfS --max-time "${CURL_TIMEOUT}" "$url" 2>/dev/null >> "$TMPFILE" || true
done
TOTAL=$(grep -c '^[0-9]' "$TMPFILE" 2>/dev/null || echo 0)

if command -v nft >/dev/null 2>&1; then
  # Backend nftables
  nft flush set inet geoip blocked 2>/dev/null || true
  # Charger par batch (performant)
  {
    echo "flush set inet geoip blocked"
    echo "add element inet geoip blocked {"
    while read -r ip; do
      [[ -n "$ip" ]] && echo "  ${ip},"
    done < "$TMPFILE"
    echo "}"
  } | nft -f - 2>/dev/null || true
  echo "$(date): GeoIP nftables updated - ${TOTAL} ranges blocked"
else
  # Backend ipset (legacy fallback)
  ipset create geoip_blocked_new hash:net -exist
  while read -r ip; do
    [[ -n "$ip" ]] && ipset add geoip_blocked_new "$ip" 2>/dev/null || true
  done < "$TMPFILE"
  ipset swap geoip_blocked_new geoip_blocked 2>/dev/null || \
    ipset rename geoip_blocked_new geoip_blocked 2>/dev/null
  ipset destroy geoip_blocked_new 2>/dev/null
  echo "$(date): GeoIP ipset updated - ${TOTAL} ranges blocked"
fi
rm -f "$TMPFILE"
GEOIPSCRIPT
  chmod +x /usr/local/bin/geoip-update.sh

  # Exécuter la première mise à jour
  log "Téléchargement des plages IP à bloquer (peut prendre quelques minutes)..."
  /usr/local/bin/geoip-update.sh | tee -a "$LOG_FILE"

  # Ajouter la règle UFW (seulement pour le backend ipset)
  if [[ "$geoip_backend" == "ipset" ]]; then
    if ! grep -q "geoip_blocked" /etc/ufw/before.rules; then
      sed -i '/^# End required lines/a \
# GeoIP blocking\
-A ufw-before-input -m set --match-set geoip_blocked src -j DROP' /etc/ufw/before.rules
    fi
  fi

  # Cron hebdomadaire pour mise à jour
  cat > /etc/cron.weekly/geoip-update << 'CRONEOF'
#!/bin/bash
/usr/local/bin/geoip-update.sh >> /var/log/geoip-update.log 2>&1
ufw reload >> /var/log/geoip-update.log 2>&1
CRONEOF
  chmod +x /etc/cron.weekly/geoip-update

  # Recharger UFW
  ufw reload
  log "Blocage GeoIP activé. $(ipset list geoip_blocked | grep -c '^[0-9]' || true) plages bloquées."
    mark_done "base_geoip"
  else
    log "base_geoip (deja fait)"
  fi
fi

# --------------------- 3bis) Données GeoIP pour WebSec (par domaine) -------------------
# WebSec applique une politique géographique par domaine au niveau L7 (allow /
# block / allow-only), là où le pare-feu ne peut que bloquer globalement au L3
# (le SNI étant chiffré, le pare-feu ignore le domaine visé). Pour cela WebSec a
# besoin des plages CIDR par pays, pour TOUS les pays — une règle "allow-only FR"
# doit pouvoir identifier les visiteurs FR même si FR n'est pas bloqué au pare-feu.
#
# On peuple /etc/websec/geoip/<cc>.zone (ipdeny, v4+v6) via un script dédié, et
# on rafraîchit chaque semaine (+ redémarrage WebSec pour recharger la base).
# Étape conditionnée à la présence de WebSec (déployé séparément).
if id websec >/dev/null 2>&1 && [[ -d /etc/websec || -x /usr/local/bin/websec ]]; then
  if step_needed "websec_geoip"; then
    section "Données GeoIP WebSec (politique par domaine, tous pays)"

    install -d -o websec -g websec -m 0755 /etc/websec/geoip

    # Rechargement à chaud (SIGHUP) : permet `systemctl reload websec` pour
    # recharger la config géo sans redémarrer ni couper les connexions.
    if systemctl list-unit-files websec.service >/dev/null 2>&1; then
      install -d -m 0755 /etc/systemd/system/websec.service.d
      cat > /etc/systemd/system/websec.service.d/reload.conf << 'RELOADEOF'
[Service]
ExecReload=/bin/kill -HUP $MAINPID
RELOADEOF
      systemctl daemon-reload
    fi

    # Script de synchronisation (déploiement atomique, idempotent)
    geoip_sync_src="${SCRIPT_DIR}/templates/websec-geoip-sync.sh"
    [[ -f "$geoip_sync_src" ]] || geoip_sync_src="${SCRIPTS_DIR}/templates/websec-geoip-sync.sh"
    install -m 0755 "$geoip_sync_src" /usr/local/bin/websec-geoip-sync.sh
    chmod +x /usr/local/bin/websec-geoip-sync.sh

    log "Téléchargement des zones CIDR par pays (ipdeny, v4+v6)..."
    /usr/local/bin/websec-geoip-sync.sh | tee -a "$LOG_FILE" || \
      log "WARN: sync GeoIP WebSec échouée (réseau ?), à relancer manuellement"

    # Cron hebdomadaire : rafraîchit les données puis recharge WebSec.
    cat > /etc/cron.weekly/websec-geoip << 'CRONEOF'
#!/bin/bash
/usr/local/bin/websec-geoip-sync.sh >> /var/log/websec-geoip.log 2>&1
# Recharger WebSec à chaud (SIGHUP) pour prendre les nouvelles zones sans couper
# les connexions ; repli sur try-restart si le reload n'est pas disponible.
systemctl reload websec >> /var/log/websec-geoip.log 2>&1 \
  || systemctl try-restart websec >> /var/log/websec-geoip.log 2>&1 || true
CRONEOF
    chmod +x /etc/cron.weekly/websec-geoip

    mark_done "websec_geoip"
  else
    log "websec_geoip (deja fait)"
  fi

  # Journal dédié : WebSec journalise chaque requête bloquée. Dans le journal
  # système, une vague de scans évinçait en quelques jours les logs ssh et
  # fail2ban. LogNamespace l'isole dans son propre journal, avec son quota.
  # Lecture : journalctl --namespace=websec -u websec
  if step_needed "websec_journal"; then
    section "Journal dédié WebSec (namespace journald)"

    cat > /etc/systemd/journald@websec.conf <<EOF
[Journal]
Storage=persistent
SystemMaxUse=${WEBSEC_JOURNAL_MAX_USE}
SystemMaxFileSize=50M
Compress=yes
EOF

    install -d -m 0755 /etc/systemd/system/websec.service.d
    cat > /etc/systemd/system/websec.service.d/journal.conf <<'JOURNALEOF'
[Service]
LogNamespace=websec
JOURNALEOF
    systemctl daemon-reload
    # LogNamespace n'est pris en compte qu'au redémarrage du service
    systemctl try-restart websec || log "WARN: redémarrage WebSec échoué, à relancer manuellement"

    mark_done "websec_journal"
  else
    log "websec_journal (deja fait)"
  fi
fi

# ---------------------------------- 4) Fail2ban ---------------------------------------
# Fail2ban surveille les logs en temps réel et bannit (via iptables) les IPs
# qui déclenchent des patterns d'attaque. Architecture en 3 niveaux :
#
#   Niveau 1 — Filtres standards (ssh, apache-auth, apache-badbots)
#     Détection d'échecs d'authentification, bots connus, scans de scripts.
#     Paramètres modérés : 5 tentatives en 10 min → ban 1h.
#
#   Niveau 2 — Filtres personnalisés (vulnscan, badagent)
#     Regex ciblant les scanners automatisés (nikto, sqlmap, zgrab...) et les
#     URLs de vulnérabilités courantes (wp-admin sur un serveur sans WordPress).
#     Paramètres agressifs : 1-3 tentatives → ban 24-48h.
#
#   Niveau 3 — Filtres étendus (deploy_fail2ban_extended)
#     POST flood, credential stuffing, ban progressif (récidive).
#     Le ban progressif multiplie la durée à chaque récidive (1h → 24h → 7j).
#
# Les TRUSTED_IPS sont exclues pour éviter de se bannir soi-même pendant le dev.
# Le backend systemd (au lieu de polling) est plus efficace sur Debian 13.
if $INSTALL_FAIL2BAN; then
  if step_needed "base_fail2ban"; then
    section "Fail2ban"
  apt_install fail2ban
  backup_file /etc/fail2ban/jail.local

  # Construire la liste des IPs à ignorer
  FAIL2BAN_IGNOREIP="127.0.0.1/8 ::1"
  if [[ -n "${TRUSTED_IPS:-}" ]]; then
    FAIL2BAN_IGNOREIP="$FAIL2BAN_IGNOREIP $TRUSTED_IPS"
    log "fail2ban: IPs de confiance ajoutées à ignoreip: $TRUSTED_IPS"
  fi

  cat >/etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend = systemd
banaction = nftables-multiport
banaction_allports = nftables-allports
ignoreip = ${FAIL2BAN_IGNOREIP}
destemail = ${EMAIL_FOR_CERTBOT}
sender = fail2ban@${DKIM_DOMAIN:-\$(hostname -d)}
mta = sendmail

[sshd]
enabled = true
port = ${SSH_PORT}
filter = sshd
logpath = %(sshd_log)s
maxretry = 3
bantime = 2h
findtime = 10m

[apache-auth]
enabled = true
logpath = /var/log/apache2/*error.log

[apache-badbots]
enabled = true
logpath = /var/log/apache2/*access.log
bantime = 24h
maxretry = 1

[apache-noscript]
enabled = true
logpath = /var/log/apache2/*error.log

[apache-botsearch]
enabled = true
logpath = /var/log/apache2/*error.log
bantime = 24h
maxretry = 2

[apache-vulnscan]
enabled = true
port = http,https
logpath = /var/log/apache2/*access.log
filter = apache-vulnscan
bantime = 48h
findtime = 1h
maxretry = 3

[apache-badagent]
enabled = true
port = http,https
logpath = /var/log/apache2/*access.log
filter = apache-badagent
bantime = 24h
findtime = 10m
maxretry = 1
EOF

  # Filtre personnalisé : scanners de vulnérabilités
  # Cible les URLs typiques des outils automatisés (wp-admin, .env, phpinfo,
  # SQLi patterns). La 3e regex attrape les requêtes 400 (Bad Request) qui
  # indiquent souvent un outil qui forge des requêtes malformées.
  cat >/etc/fail2ban/filter.d/apache-vulnscan.conf <<'FILTEREOF'
[Definition]
# Détection des scanners de vulnérabilités et tentatives d'exploitation
failregex = ^<HOST> -.*"(GET|POST|HEAD).*(wp-login|wp-admin|wp-content|wp-includes|xmlrpc\.php|\.env|\.git|config\.php|phpinfo|phpmyadmin|pma|adminer|\.sql|\.bak|shell|eval\(|base64_decode|/etc/passwd|\.\.\/|%%2e%%2e|%%00|<script|\.asp|\.aspx|cgi-bin|\.cgi|myadmin|mysql|setup\.php|install\.php).*".*$
            ^<HOST> -.*"(GET|POST).*(union.*select|concat\(|information_schema|load_file|into.*outfile|benchmark\().*".*$
            ^<HOST> -.*"(GET|POST|OPTIONS|PUT|DELETE).*" 400 .*$
ignoreregex =
FILTEREOF

  # Filtre User-Agents malveillants : deux catégories distinctes.
  # - Ligne 1 : outils de pentest nommés (nikto, sqlmap, nuclei, burp...)
  # - Ligne 2 : clients HTTP génériques souvent utilisés par des scripts (python-requests, curl/)
  # - Ligne 3 : requêtes sans User-Agent ni Referer (bots primitifs)
  # L'ignoreregex protège les bots légitimes (Googlebot, bingbot, etc.).
  cat >/etc/fail2ban/filter.d/apache-badagent.conf <<'FILTEREOF'
[Definition]
# Détection des User-Agents de bots malveillants et scanners
failregex = ^<HOST> -.*".*".*(nikto|sqlmap|nmap|masscan|zgrab|censys|shodan|nuclei|dirbuster|gobuster|wfuzz|ffuf|burp|acunetix|nessus|openvas|w3af|arachni|skipfish|wpscan|joomscan|droopescan|hydra|medusa).*$
          ^<HOST> -.*".*".*(python-requests/|python-urllib|curl/|wget/|libwww-perl|lwp-trivial|Go-http-client|Java/|Ruby|Scrapy|HttpClient|okhttp).*$
          ^<HOST> -.*"-" "-"$
ignoreregex = ^<HOST> -.*".*".*(Googlebot|bingbot|Baiduspider|YandexBot|DuckDuckBot|facebookexternalhit|Twitterbot|LinkedInBot|WhatsApp|Slackbot|TelegramBot).*$
FILTEREOF
  # Filtres étendus (POST flood, credential stuffing, ban progressif)
  deploy_fail2ban_extended

  systemctl enable --now fail2ban
  fail2ban-client reload
  log "Fail2ban actif (SSH + filtres Apache + protection étendue)."
    mark_done "base_fail2ban"
  else
    log "base_fail2ban (deja fait)"
  fi
fi

# ---------------------------------- 5) Yggdrasil (réseau maillé chiffré) ---------------
# Yggdrasil : réseau overlay IPv6 chiffré, routage mesh peer-to-peer.
# Fournit une adresse IPv6 stable (200::/7) indépendante du FAI.
# Utile pour : accès SSH entre machines sans IP publique, réseau privé chiffré,
# contournement de NAT, résilience réseau.
if ${INSTALL_YGGDRASIL:-false}; then
  if step_needed "base_yggdrasil"; then
    section "Yggdrasil (réseau maillé IPv6 chiffré)"

    # Ajouter le dépôt officiel Yggdrasil
    if [[ ! -f /etc/apt/sources.list.d/yggdrasil.list ]]; then
      ygg_key="/usr/share/keyrings/yggdrasil-archive-keyring.gpg"
      curl -fsSL "https://neilalexander.s3.dualstack.eu-west-2.amazonaws.com/deb/key.txt" \
        | gpg --dearmor -o "$ygg_key"
      chmod 644 "$ygg_key"
      echo "deb [signed-by=${ygg_key}] https://neilalexander.s3.dualstack.eu-west-2.amazonaws.com/deb/ debian yggdrasil" \
        > /etc/apt/sources.list.d/yggdrasil.list
      apt-get update -qq
      log "Dépôt Yggdrasil ajouté."
    fi

    apt_install yggdrasil

    # Générer la config par défaut si absente
    if [[ ! -f /etc/yggdrasil/yggdrasil.conf ]]; then
      mkdir -p /etc/yggdrasil
      yggdrasil -genconf > /etc/yggdrasil/yggdrasil.conf
      # Le service tourne en tant que user yggdrasil — il doit pouvoir lire la config
      chown root:yggdrasil /etc/yggdrasil/yggdrasil.conf
      chmod 640 /etc/yggdrasil/yggdrasil.conf
      log "Configuration Yggdrasil générée."
    fi

    # Ajouter des peers publics pour la connectivité initiale
    # (sans peers, le nœud est isolé)
    ygg_conf="/etc/yggdrasil/yggdrasil.conf"
    backup_file "$ygg_conf"

    # Injecter des peers publics si la liste est vide (TLS + QUIC)
    if grep -q 'Peers: \[\]' "$ygg_conf" 2>/dev/null; then
      sed -i 's|Peers: \[\]|Peers: [\n    tls://fr2.servers.yggdrasil.eu:23108\n    tls://51.15.204.214:54321\n    tls://ygg-uplink.thingylabs.io:443\n    quic://37.186.113.100:1515\n    quic://scarlet.mboa.dev:3443\n  ]|' "$ygg_conf"
      log "Peers publics ajoutés (TLS + QUIC, FR/EU)."
    fi

    # Activer le listener QUIC pour accepter les peerings entrants (UDP, performant)
    if grep -q 'Listen: \[\]' "$ygg_conf" 2>/dev/null; then
      sed -i 's|Listen: \[\]|Listen: [\n    quic://[::]:9002\n    tls://[::]:9001\n  ]|' "$ygg_conf"
      log "Listeners activés (QUIC :9002, TLS :9001)."
    fi

    # Permissions : le service tourne en tant que user yggdrasil
    chown root:yggdrasil /etc/yggdrasil/yggdrasil.conf
    chmod 640 /etc/yggdrasil/yggdrasil.conf

    # Activer et démarrer le service
    systemctl enable --now yggdrasil
    sleep 2

    # Récupérer l'adresse IPv6 Yggdrasil
    ygg_ip=""
    ygg_ip=$(yggdrasilctl getSelf 2>/dev/null | grep -oP 'IPv6 address: \K[^ ]+' || true)
    if [[ -z "$ygg_ip" ]]; then
      ygg_ip=$(ip -6 addr show tun0 2>/dev/null | grep -oP '200:[0-9a-f:]+' | head -1 || true)
    fi
    log "Yggdrasil actif. IPv6 : ${ygg_ip:-'(en attente de peers)'}"

    # Ouvrir les ports Yggdrasil dans UFW si actif
    if $INSTALL_UFW && command -v ufw >/dev/null 2>&1; then
      ufw allow in on tun0 comment "Yggdrasil mesh network" 2>/dev/null || true
      ufw allow 9001/tcp comment "Yggdrasil TLS peering" 2>/dev/null || true
      ufw allow 9002/udp comment "Yggdrasil QUIC peering" 2>/dev/null || true
      log "UFW : ports Yggdrasil ouverts (tun0, TLS :9001/tcp, QUIC :9002/udp)."
    fi

    mark_done "base_yggdrasil"
  else
    log "base_yggdrasil (deja fait)"
  fi
fi
