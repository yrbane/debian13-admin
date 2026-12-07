#!/usr/bin/env bats

load test_helper

# Rétention des journaux : journald gère seul son quota, et WebSec — très
# bavard — écrit dans un journal dédié pour ne pas évincer ssh et fail2ban.

ROOT_DIR="${BATS_TEST_DIRNAME}/.."

setup() {
  setup_test_env
  override_paths
  source "${ROOT_DIR}/lib/core.sh"
  source "${ROOT_DIR}/lib/constants.sh"
}

teardown() { teardown_test_env; }

@test "journald: les quotas sont des tailles journald valides" {
  [[ "$JOURNALD_SYSTEM_MAX_USE" =~ ^[0-9]+[MG]$ ]]
  [[ "$WEBSEC_JOURNAL_MAX_USE" =~ ^[0-9]+[MG]$ ]]
}

@test "journald: le quota système vient de la constante" {
  run grep -F 'SystemMaxUse=${JOURNALD_SYSTEM_MAX_USE}' "${ROOT_DIR}/lib/install-security.sh"
  [ "$status" -eq 0 ]
}

# Une purge par cron plus stricte que SystemMaxUse rendait le quota journald
# inopérant et limitait tout l'historique à ~3 jours.
@test "journald: le cron de nettoyage ne purge plus le journal" {
  run grep -E 'journalctl .*--vacuum' "${ROOT_DIR}/templates/cleanup-caches.sh.template"
  [ "$status" -ne 0 ]
}

@test "journald: WebSec écrit dans son propre namespace" {
  run grep -F 'LogNamespace=websec' "${ROOT_DIR}/lib/install-base.sh"
  [ "$status" -eq 0 ]
}

@test "journald: le namespace WebSec a son propre quota" {
  run grep -F '/etc/systemd/journald@websec.conf' "${ROOT_DIR}/lib/install-base.sh"
  [ "$status" -eq 0 ]
  run grep -F 'SystemMaxUse=${WEBSEC_JOURNAL_MAX_USE}' "${ROOT_DIR}/lib/install-base.sh"
  [ "$status" -eq 0 ]
}

@test "journald: les alertes lisent aussi le namespace WebSec" {
  run grep -E 'journalctl .*--namespace=\+websec .*-u websec' "${ROOT_DIR}/lib/helpers.sh"
  [ "$status" -eq 0 ]
}
