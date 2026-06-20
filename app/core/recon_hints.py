"""Pistas de recon reutilizables. Subdominios con NOMBRE sensible (dev/staging/admin/vpn…):
si aparecen en índices pasivos conviene VERIFICARLOS — suelen ser entornos olvidados, sin
endurecer (paneles, DBs, CI) que el DNS "de producción" no muestra."""
from __future__ import annotations

import re

# Etiquetas de subdominio que sugieren un entorno interno/olvidado de alto interés.
SENSITIVE_SUB_LABELS = {
    "dev", "development", "develop", "staging", "stage", "stg", "test", "testing", "qa", "uat",
    "sandbox", "demo", "preprod", "pre", "beta", "alpha", "int", "internal", "intranet", "corp",
    "priv", "private", "vpn", "admin", "adminer", "panel", "cpanel", "plesk", "webmail", "mail",
    "jenkins", "gitlab", "git", "svn", "ci", "cd", "grafana", "kibana", "prometheus", "nagios",
    "zabbix", "phpmyadmin", "pma", "db", "database", "sql", "mysql", "postgres", "mongo", "redis",
    "backup", "bak", "old", "legacy", "temp", "tmp", "jira", "confluence", "sonar", "nexus",
    "harbor", "vault", "consul", "rancher", "portainer", "k8s", "kube", "status", "monitor",
    "monitoring", "ftp", "sftp", "rdp", "ssh", "citrix", "owa", "exchange", "sharepoint", "vcenter",
}


def sensitive_sub_label(host: str, domain: str) -> str | None:
    """Si algún label del subdominio (host bajo `domain`) es sensible, devuelve ese label; None si no.
    Ej.: sensitive_sub_label('dev.api.acme.com', 'acme.com') -> 'dev'."""
    h = (host or "").strip().lower().rstrip(".")
    d = (domain or "").strip().lower().rstrip(".")
    if not h or h == d or not h.endswith("." + d):
        return None
    prefix = h[: -(len(d) + 1)]                     # parte por delante del dominio
    for label in re.split(r"[.\-_]", prefix):
        if label in SENSITIVE_SUB_LABELS:
            return label
    return None
