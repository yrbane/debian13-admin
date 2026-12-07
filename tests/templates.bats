#!/usr/bin/env bats

load test_helper

# Vérifications statiques des templates Apache et des pages d'erreur.

TEMPLATES_DIR="${BATS_TEST_DIRNAME}/../templates"

# Renvoie la ligne qui précède la condition de blocage des user-agents.
line_before_bad_bot_cond() {
  grep -B1 -F 'RewriteCond %{HTTP_USER_AGENT}' "$1" | head -n 1
}

# --- Blocage des mauvais user-agents ---
# Sans exemption, la redirection interne vers l'ErrorDocument 403 est elle-même
# interdite : Apache boucle (AH00124) et journalise une 500 au lieu d'une 403.

@test "templates: vhost-https exempte /errorpages/ du blocage user-agent" {
  run line_before_bad_bot_cond "${TEMPLATES_DIR}/vhost-https.conf.template"
  [[ "$output" == *'RewriteCond %{REQUEST_URI} !^/errorpages/'* ]]
}

@test "templates: vhost-wildcard exempte /errorpages/ du blocage user-agent" {
  run line_before_bad_bot_cond "${TEMPLATES_DIR}/vhost-wildcard.conf.template"
  [[ "$output" == *'RewriteCond %{REQUEST_URI} !^/errorpages/'* ]]
}

@test "templates: tout blocage user-agent est précédé de l'exemption /errorpages/" {
  local tmpl failed=0
  for tmpl in "${TEMPLATES_DIR}"/*.template; do
    grep -qF 'RewriteCond %{HTTP_USER_AGENT}' "$tmpl" || continue
    [[ "$(line_before_bad_bot_cond "$tmpl")" == *'!^/errorpages/'* ]] || {
      echo "Exemption manquante : ${tmpl}"
      failed=1
    }
  done
  [ "$failed" -eq 0 ]
}

# --- Pages d'erreur ---
# Un accès direct (sans REDIRECT_STATUS) ne doit pas simuler une erreur 500 :
# cela fausse les journaux et déclenche une notification à l'administrateur.

@test "templates: error-page-webgl répond 404 par défaut en accès direct" {
  run grep -E '^\$error_code = ' "${TEMPLATES_DIR}/error-page-webgl.php"
  [[ "$output" == *'?? 404'* ]]
  [[ "$output" != *'?? 500'* ]]
}

@test "templates: error-page répond 404 par défaut en accès direct" {
  run grep -E '^\$error_code = \$_' "${TEMPLATES_DIR}/error-page.php"
  [[ "$output" == *'?? 404'* ]]
  [[ "$output" != *'?? 500'* ]]
}

# Un accès direct avec ?code=5xx ne doit pas notifier l'administrateur : seule
# une vraie erreur Apache (REDIRECT_STATUS présent) déclenche l'envoi.

@test "templates: error-page-webgl ne notifie que les vraies erreurs Apache" {
  run grep -B1 -F 'send_error_notification($error_code);' "${TEMPLATES_DIR}/error-page-webgl.php"
  [[ "$output" == *"isset(\$_SERVER['REDIRECT_STATUS'])"* ]]
}
