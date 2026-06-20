"""Generador del Grafo de Entidades (Fase 4 del spec).

Analiza los findings de un escaneo completado y deriva los nodos (Entity) y las
conexiones (Edge) que componen la topología de la superficie de ataque del cliente.
"""
from __future__ import annotations

import logging
import re
from urllib.parse import urlparse

from sqlalchemy import select

from app.core.domain_utils import looks_like_domain
from storage.database import get_session
from storage.models import Edge, Entity, Finding, ScanFinding

logger = logging.getLogger(__name__)


async def build_scan_graph(scan_id: str, apex_domain: str) -> None:
    """Parsea los findings de un scan y genera el grafo de entidades y relaciones."""
    logger.info("Construyendo grafo para scan %s (dominio: %s)...", scan_id, apex_domain)
    
    async with get_session() as session:
        # 1. Obtener todos los findings de este scan
        stmt = (
            select(Finding)
            .join(ScanFinding, ScanFinding.finding_id == Finding.id)
            .where(ScanFinding.scan_id == scan_id)
        )
        res = await session.execute(stmt)
        findings = res.scalars().all()

        # Colección local de entidades y aristas en memoria para dedup
        # (type, value) -> Entity object (without ID yet)
        entities_dict: dict[tuple[str, str], Entity] = {}
        # List of tuples: (source_type, source_value, target_type, target_value, relation)
        edges_to_create: set[tuple[str, str, str, str, str]] = set()

        # Helper para registrar una entidad
        def add_entity(etype: str, val: str) -> None:
            val_clean = val.strip().lower()
            if not val_clean:
                return
            key = (etype, val_clean)
            if key not in entities_dict:
                entities_dict[key] = Entity(scan_id=scan_id, type=etype, value=val_clean)

        # Helper para registrar una relación
        def add_edge(src_type: str, src_val: str, tgt_type: str, tgt_val: str, rel: str) -> None:
            src_clean = src_val.strip().lower()
            tgt_clean = tgt_val.strip().lower()
            if not src_clean or not tgt_clean:
                return
            # Asegurar que ambas entidades existan en la colección
            add_entity(src_type, src_clean)
            add_entity(tgt_type, tgt_clean)
            edges_to_create.add((src_type, src_clean, tgt_type, tgt_clean, rel))

        # Añadir la entidad raíz
        add_entity("domain", apex_domain)

        # 2. Analizar cada finding para derivar nodos y aristas
        for f in findings:
            desc = f.description or ""
            evidence = f.evidence or ""

            # --- SUBDOMINIOS ---
            if f.category == "subdomain":
                sub = f.title.strip().lower()
                if sub and sub != apex_domain:
                    add_entity("subdomain", sub)
                    add_edge("subdomain", sub, "domain", apex_domain, "child_of")

            # --- DNS Y SERVIDORES ---
            elif f.category == "dns":
                # dns_records emite title="MX <dominio>" / "NS <dominio>" y la
                # evidencia trae el host real: "MX 10 mail.ejemplo.com." / "NS ns1.ejemplo.com."
                title_up = f.title.upper()
                if title_up.startswith("MX "):
                    hosts = re.findall(r"[\w.-]+\.[a-z]{2,}", evidence, re.I)
                    if hosts:
                        mx_server = hosts[-1].rstrip(".").lower()
                        if mx_server and mx_server != apex_domain:
                            add_entity("domain", mx_server)
                            add_edge("domain", apex_domain, "domain", mx_server, "has_mx")
                elif title_up.startswith("NS "):
                    hosts = re.findall(r"[\w.-]+\.[a-z]{2,}", evidence, re.I)
                    if hosts:
                        ns_server = hosts[-1].rstrip(".").lower()
                        if ns_server and ns_server != apex_domain:
                            add_entity("domain", ns_server)
                            add_edge("domain", apex_domain, "domain", ns_server, "has_ns")

            # --- INTELIGENCIA DE IP / ASN ---
            elif f.category == "infra" and f.source == "ip_intel":
                # Evidencia estructurada de ip_intel:
                # IP: 1.2.3.4
                # Dueno: Cloudflare, Inc.
                # Hosts en esta IP: sub1.dom.com, sub2.dom.com
                ip = None
                org = None
                hosts = []
                for line in evidence.splitlines():
                    if line.startswith("IP:"):
                        ip = line.split(":", 1)[1].strip().lower()
                    elif line.startswith("Dueno:"):
                        org = line.split(":", 1)[1].strip()
                    elif line.startswith("Hosts en esta IP:"):
                        hosts_raw = line.split(":", 1)[1].strip()
                        hosts = [h.strip().lower() for h in hosts_raw.split(",") if h.strip()]

                if ip:
                    add_entity("ip", ip)
                    if org:
                        add_entity("asn", org)
                        add_edge("ip", ip, "asn", org, "belongs_to")
                    for host in hosts:
                        htype = "domain" if host == apex_domain else "subdomain"
                        add_entity(htype, host)
                        add_edge(htype, host, "ip", ip, "resolves_to")
                        if host != apex_domain:
                            add_edge(htype, host, "domain", apex_domain, "child_of")

            # --- VECINOS REVERSE IP ---
            elif f.category == "infra" and f.source == "reverse_ip":
                # Ej: "Comparte IP 1.2.3.4: otherdomain.com"
                m = re.search(r"IP\s+([\d\.]+):\s*([\w\.-]+\.[a-z]{2,})", f.title, re.I)
                if m:
                    ip = m.group(1).lower()
                    other_domain = m.group(2).lower()
                    add_entity("ip", ip)
                    add_entity("domain", other_domain)
                    add_edge("domain", other_domain, "ip", ip, "resolves_to")

            # --- PUERTOS / CVES POR IP (Shodan InternetDB) ---
            elif f.category == "infra" and f.source == "internetdb":
                fp = f.fingerprint or ""
                # CVE: fingerprint "infra|cve|{ip}|{cve}" -> arista ip --expone--> cve
                if fp.startswith("infra|cve|"):
                    bits = fp.split("|")
                    if len(bits) >= 4:
                        ip, cve = bits[2].lower(), bits[3].upper()
                        add_entity("ip", ip)
                        add_entity("cve", cve)
                        add_edge("ip", ip, "cve", cve, "exposes")

            # --- SUBDOMAIN TAKEOVER ---
            elif f.category == "infra" and f.source == "subdomain_takeover":
                # fingerprint: infra|takeover|{host} o infra|takeover_review|{host}
                host = (f.fingerprint or "").split("|")[-1].strip().lower()
                if host and host != apex_domain:
                    add_entity("subdomain", host)
                    add_edge("subdomain", host, "domain", apex_domain, "child_of")

            # --- DOMINIOS RELACIONADOS (enlazados en la pagina, urlscan/homepage) ---
            # Solo el marcador 'infra|linked|{host}' (dominios de terceros reales);
            # NO los 'infra|internal_links|' (rutas del propio sitio, no son nodos).
            elif f.category == "infra" and "infra|linked|" in (f.fingerprint or ""):
                # fingerprint: infra|linked|{host}
                other_domain = (f.fingerprint or "").split("|")[-1].strip().lower()
                if not other_domain:
                    other_domain = (evidence.split() or [""])[0].strip().lower()
                if other_domain and other_domain != apex_domain and looks_like_domain(other_domain):
                    add_entity("domain", other_domain)
                    add_edge("domain", apex_domain, "domain", other_domain, "links_to")

            # --- CERTIFICADOS COMPARTIDOS ---
            elif f.category == "infra" and ("shared_cert" in f.fingerprint or "comparte cert" in f.title.lower()):
                # Evidencia contiene el dominio co-alojado
                other_domain = evidence.strip().lower()
                if other_domain:
                    cert_name = f"Certificado {apex_domain}"
                    add_entity("certificate", cert_name)
                    add_edge("domain", apex_domain, "certificate", cert_name, "has_cert")
                    add_entity("domain", other_domain)
                    add_edge("domain", other_domain, "certificate", cert_name, "shares_with")

            # --- TECNOLOGÍAS WEB Y CVES ---
            elif f.category == "tech":
                if "tecnología detectada" in f.title.lower():
                    # Ej: "Tecnología detectada: WordPress 5.2.1"
                    m = re.match(r"tecnología detectada:\s*(.+)", f.title, re.I)
                    if m:
                        tech_val = m.group(1).strip()
                        add_entity("technology", tech_val)
                        add_edge("domain", apex_domain, "technology", tech_val, "runs")
                elif f.source == "tech_fingerprint" and f.title.upper().startswith("CVE-"):
                    # Ej: "CVE-2019-8942 — WordPress 5.2.1 (CVSS 8.8)"
                    m = re.match(r"(CVE-\d{4}-\d+)\s*—\s*([^\(]+)", f.title, re.I)
                    if m:
                        cve_id = m.group(1).strip().upper()
                        tech_val = m.group(2).strip()
                        add_entity("cve", cve_id)
                        add_entity("technology", tech_val)
                        add_edge("technology", tech_val, "cve", cve_id, "has_cve")
                        add_edge("domain", apex_domain, "technology", tech_val, "runs")

            # --- ARCHIVOS SENSIBLES / WAYBACK ---
            elif f.category == "exposure" and f.source == "wayback_sensitive":
                # Evidencia: "URL encontrada: https://sub.ejemplo.com/.env\n..."
                for line in evidence.splitlines():
                    if line.startswith("URL encontrada:"):
                        url = line.split(":", 1)[1].strip()
                        try:
                            parsed_url = urlparse(url)
                            host = parsed_url.netloc.lower()
                            add_entity("historic_url", url)
                            if host:
                                htype = "domain" if host == apex_domain else "subdomain"
                                add_entity(htype, host)
                                add_edge("historic_url", url, htype, host, "found_in")
                        except Exception:
                            # Fallback si no parsea
                            add_entity("historic_url", url)
                            add_edge("historic_url", url, "domain", apex_domain, "found_in")
                        break

        # 3. Guardar entidades en la base de datos
        # Insertar entidades y recopilar sus IDs generados
        inserted_entities: dict[tuple[str, str], int] = {}
        
        for (etype, evalue), entity_obj in entities_dict.items():
            # Buscar si ya existe para este scan (en teoría no por la colección de arriba, pero por robustez)
            stmt = select(Entity).where(
                Entity.scan_id == scan_id,
                Entity.type == etype,
                Entity.value == evalue
            )
            existing_ent = (await session.execute(stmt)).scalar_one_or_none()
            if existing_ent:
                inserted_entities[(etype, evalue)] = existing_ent.id
            else:
                session.add(entity_obj)
                await session.flush()  # Generar ID
                inserted_entities[(etype, evalue)] = entity_obj.id

        # 4. Guardar aristas en la base de datos
        for src_type, src_val, tgt_type, tgt_val, rel in edges_to_create:
            src_id = inserted_entities.get((src_type, src_val))
            tgt_id = inserted_entities.get((tgt_type, tgt_val))
            
            if src_id is not None and tgt_id is not None:
                # Verificar si ya existe esta conexión en el scan
                stmt = select(Edge).where(
                    Edge.scan_id == scan_id,
                    Edge.source_id == src_id,
                    Edge.target_id == tgt_id,
                    Edge.relation == rel
                )
                existing_edge = (await session.execute(stmt)).scalar_one_or_none()
                if not existing_edge:
                    edge_obj = Edge(
                        scan_id=scan_id,
                        source_id=src_id,
                        target_id=tgt_id,
                        relation=rel
                    )
                    session.add(edge_obj)
        
        await session.flush()
        logger.info(
            "Grafo del scan %s construido con éxito: %d nodos, %d relaciones.",
            scan_id, len(inserted_entities), len(edges_to_create)
        )
