// Glosario / Guía de referencia (Bug Bounty / Hunter) — CONTENIDO EDUCATIVO.
// NO ejecuta nada. Los comandos son herramientas estándar de enumeración/testing que el
// HUMANO corre SOLO contra objetivos AUTORIZADOS / in-scope. Para explotación específica:
// metodología + enlaces a referencias (PortSwigger, docs oficiales), no payloads turnkey.
//
// ESCALABLE: agregar una entrada = agregar un objeto a GLOSSARY (no se toca código de la UI).

export interface CmdBlock {
  tool: string;        // herramienta (nmap, sqlmap, smbclient…)
  cmd: string;         // comando estándar (con <placeholders>)
  note?: string;       // qué hace / qué mirar
}

export interface GlossarySection {
  label: string;       // "Riesgos comunes", "Cómo enumerarlo", "Cómo confirmar"…
  body?: string;       // párrafo
  items?: string[];    // viñetas
  cmds?: CmdBlock[];   // bloques de comando copiables
}

export type GlossaryKind = "ports" | "web" | "recon";

// Enlace de una tarjeta a otra parte: ruta interna del Crawler, otra tarjeta del glosario, o
// una URL externa. La UI lo renderiza como link/acción.
export interface GlossaryLink {
  label: string;
  to?: string;     // ruta interna (ej. "/active", "/tools")
  card?: string;   // id de otra tarjeta del glosario (abre esa ficha)
  url?: string;    // URL externa
}

export interface GlossaryCard {
  id: string;
  glossary: GlossaryKind;              // a qué guía pertenece
  title: string;                       // "SMB — 139/445 (TCP)" / "1. Scope y reglas"
  subtitle?: string;                   // servicio / familia OWASP / fase
  tags: string[];                      // para búsqueda/filtro
  summary: string;                     // qué es / qué hacer (1-2 frases)
  sections: GlossarySection[];
  reference?: { label: string; url: string };
  order?: number;                      // recon: orden del paso (1→9)
  links?: GlossaryLink[];              // tools del Crawler / glosarios relacionados
}

export const GLOSSARY_CATEGORIES: { key: GlossaryKind; label: string }[] = [
  { key: "recon", label: "Metodología de Recon" },
  { key: "ports", label: "Puertos y servicios" },
  { key: "web", label: "Web / OWASP Top 10" },
];

// Principio que se muestra arriba de la guía de metodología.
export const RECON_PRINCIPLE =
  "El recon mapea la cancha; el bug sale del testing manual. Poné un límite de tiempo al recon " +
  "y pasá a testear. Volumen no es valor.";

// ════════════════════════════════════════════════════════════════════════════
// GLOSARIO 1 — PUERTOS Y SERVICIOS
// ════════════════════════════════════════════════════════════════════════════
const PORTS: GlossaryCard[] = [
  {
    id: "ftp-21", glossary: "ports", title: "FTP — 21 (TCP)", subtitle: "File Transfer Protocol",
    tags: ["ftp", "21", "anonymous", "transferencia"],
    summary: "Transferencia de archivos en texto plano. Credenciales y datos viajan sin cifrar; a veces permite acceso anónimo.",
    sections: [
      { label: "Riesgos comunes", items: [
        "Login anónimo (anonymous/anonymous) con lectura/escritura.",
        "Credenciales en claro (sniffing en la misma red).",
        "Versiones viejas con CVEs (vsftpd, ProFTPD).",
      ] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -sV -p21 --script ftp-anon,ftp-bounce,ftp-syst <ip>", note: "Versión + login anónimo + bounce." },
        { tool: "ftp", cmd: "ftp <ip>   # usuario: anonymous, pass: vacío o email", note: "Probar acceso anónimo manual." },
      ] },
      { label: "Qué buscar", body: "Banner con versión exacta, 'Anonymous access allowed', directorios con escritura (subir un archivo de prueba propio)." },
      { label: "Falsos positivos / notas", body: "FTPS (FTP sobre TLS) cambia el banner. El 'bounce' suele estar deshabilitado. Confirmá la versión real contra el changelog antes de asumir un CVE." },
    ],
  },
  {
    id: "ssh-22", glossary: "ports", title: "SSH — 22 (TCP)", subtitle: "Secure Shell",
    tags: ["ssh", "22", "openssh"],
    summary: "Acceso remoto cifrado. Bien configurado es seguro; el riesgo está en credenciales débiles, claves filtradas y versiones viejas.",
    sections: [
      { label: "Riesgos comunes", items: [
        "Contraseñas débiles / por defecto (si PasswordAuthentication está on).",
        "Claves privadas filtradas (repos, backups).",
        "Algoritmos/versiones obsoletas; user enumeration en OpenSSH viejos.",
      ] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -sV -p22 --script ssh2-enum-algos,ssh-auth-methods <ip>", note: "Versión + algoritmos + métodos de auth." },
        { tool: "ssh", cmd: "ssh -v <ip>   # ver banner y métodos ofrecidos", note: "El verbose muestra versión y auth." },
      ] },
      { label: "Qué buscar", body: "Versión de OpenSSH (banner), si acepta password (no solo key), algoritmos débiles." },
      { label: "Falsos positivos / notas", body: "Probar credenciales = fuerza bruta: solo con autorización explícita y rate-limit. La versión del banner puede estar parcheada por backport (Debian/Ubuntu) aunque parezca vieja." },
    ],
  },
  {
    id: "telnet-23", glossary: "ports", title: "Telnet — 23 (TCP)", subtitle: "Terminal remota (sin cifrar)",
    tags: ["telnet", "23"],
    summary: "Terminal remota en texto plano. Obsoleto: todo (incluida la contraseña) viaja sin cifrar. Su sola presencia ya es un hallazgo.",
    sections: [
      { label: "Riesgos comunes", items: ["Credenciales en claro.", "Default creds en equipos de red/IoT.", "Servicio que debería estar apagado (usar SSH)."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -sV -p23 --script telnet-encryption,telnet-ntlm-info <ip>", note: "Banner + si soporta cifrado." },
        { tool: "telnet", cmd: "telnet <ip> 23", note: "Ver el banner / prompt de login." },
      ] },
      { label: "Qué buscar", body: "Banner del dispositivo (marca/modelo → buscar default creds documentadas), prompt de login." },
      { label: "Falsos positivos / notas", body: "Reportá la exposición; NO pruebes default creds salvo autorización. Banners de routers/switches identifican el fabricante." },
    ],
  },
  {
    id: "smtp-25", glossary: "ports", title: "SMTP — 25 / 465 / 587 (TCP)", subtitle: "Correo (envío)",
    tags: ["smtp", "25", "465", "587", "mail", "open relay"],
    summary: "Servidor de correo saliente. Riesgo: open relay (envía mail de cualquiera) y enumeración de usuarios.",
    sections: [
      { label: "Riesgos comunes", items: ["Open relay (spam/phishing en tu nombre).", "User enumeration (VRFY/EXPN/RCPT).", "STARTTLS mal configurado."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -sV -p25,465,587 --script smtp-commands,smtp-open-relay,smtp-enum-users <ip>", note: "Comandos soportados + relay + usuarios." },
        { tool: "swaks", cmd: "swaks --to test@<dominio> --server <ip>   # prueba de envío", note: "Sólo a una casilla PROPIA / autorizada." },
      ] },
      { label: "Qué buscar", body: "VRFY/EXPN habilitados, 'Relaying allowed', banner con software/versión (Postfix/Exim)." },
      { label: "Falsos positivos / notas", body: "Muchos servidores responden 250 a todo (no implica relay real); confirmá el relay enviando a un dominio externo PROPIO. La política de correo (SPF/DMARC) se ve por DNS, no por este puerto." },
    ],
  },
  {
    id: "dns-53", glossary: "ports", title: "DNS — 53 (TCP/UDP)", subtitle: "Domain Name System",
    tags: ["dns", "53", "zone transfer", "axfr"],
    summary: "Resolución de nombres. Riesgo: transferencia de zona (AXFR) que filtra todo el inventario de subdominios, y registros que exponen infraestructura.",
    sections: [
      { label: "Riesgos comunes", items: ["Zone transfer (AXFR) abierto → todos los subdominios.", "Registros internos expuestos.", "DNS recursivo abierto (amplificación)."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "dig", cmd: "dig AXFR <dominio> @<ns_ip>", note: "Intento de transferencia de zona." },
        { tool: "nmap", cmd: "nmap -sU -sT -p53 --script dns-recursion,dns-zone-transfer <ip>", note: "Recursión + AXFR." },
        { tool: "dnsx/subfinder", cmd: "subfinder -d <dominio> | dnsx -a -resp", note: "Enumeración pasiva de subdominios + resolución." },
      ] },
      { label: "Qué buscar", body: "AXFR exitoso (lista de registros), registros TXT/SRV reveladores, hosts internos." },
      { label: "Falsos positivos / notas", body: "AXFR casi siempre está cerrado; un fallo es lo normal. La enumeración pasiva (crt.sh, subfinder) suele dar más que el DNS directo." },
    ],
  },
  {
    id: "http-80-443", glossary: "ports", title: "HTTP/HTTPS — 80 / 443 (TCP)", subtitle: "Web",
    tags: ["http", "https", "80", "443", "web", "tls"],
    summary: "Servicio web. La superficie principal de bug bounty. En 443, además, el certificado TLS revela hosts y la postura de cifrado.",
    sections: [
      { label: "Riesgos comunes", items: ["Toda la familia OWASP (ver guía Web).", "TLS débil / certificado vencido o mal emitido.", "Headers de seguridad ausentes; tecnología/versión expuesta."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "httpx", cmd: "httpx -u <host> -title -tech-detect -status-code -tls-probe", note: "Vivo + título + tecnología + TLS." },
        { tool: "nmap", cmd: "nmap -sV -p80,443 --script http-title,http-headers,ssl-cert,ssl-enum-ciphers <ip>", note: "Headers, cert, ciphers." },
        { tool: "nuclei", cmd: "nuclei -u https://<host> -t http/   # templates (autorizado)", note: "Detecciones por template; correr con criterio." },
      ] },
      { label: "Qué buscar", body: "Tecnología/versión (Server, X-Powered-By), SANs del certificado (más hosts), rutas en robots.txt, paneles de admin." },
      { label: "Falsos positivos / notas", body: "Un WAF puede falsear respuestas. La 'versión potencial por banner' no es una vuln confirmada. Ver la guía Web/OWASP para el testing de aplicación." },
    ],
  },
  {
    id: "pop-imap", glossary: "ports", title: "POP3 / IMAP — 110 / 143 (995 / 993 TLS)", subtitle: "Correo (lectura)",
    tags: ["pop3", "imap", "110", "143", "mail"],
    summary: "Recepción/lectura de correo. Riesgo: credenciales en claro si no hay TLS, y software con CVEs (Dovecot, Courier).",
    sections: [
      { label: "Riesgos comunes", items: ["Auth en texto plano (sin STARTTLS).", "Versiones viejas con CVEs.", "User enumeration por mensajes de error."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -sV -p110,143,993,995 --script pop3-capabilities,imap-capabilities <ip>", note: "Capacidades + versión." },
        { tool: "openssl", cmd: "openssl s_client -connect <ip>:993   # banner sobre TLS", note: "Ver banner/capacidades cifradas." },
      ] },
      { label: "Qué buscar", body: "Si ofrece login sin STARTTLS, software/versión, métodos de auth." },
      { label: "Falsos positivos / notas", body: "Probar credenciales = fuerza bruta (solo autorizado). El banner puede estar backporteado." },
    ],
  },
  {
    id: "smb-445", glossary: "ports", title: "SMB — 139 / 445 (TCP)", subtitle: "Server Message Block / CIFS",
    tags: ["smb", "445", "139", "cifs", "netbios", "share", "null session"],
    summary: "Compartición de archivos/impresoras en redes Windows. Históricamente muy explotado: shares anónimos, null sessions y CVEs gusano (EternalBlue).",
    sections: [
      { label: "Riesgos comunes", items: [
        "Recursos compartidos accesibles sin auth (null session / guest).",
        "Versiones vulnerables: SMBv1 (MS17-010 / EternalBlue), SMBGhost (CVE-2020-0796).",
        "Firma SMB deshabilitada (relay), info de dominio/usuarios expuesta.",
      ] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -p139,445 --script smb-os-discovery,smb-protocols,smb-security-mode,smb-enum-shares,smb-vuln-* <ip>", note: "SO, dialectos, firma, shares y chequeo de vulns conocidas." },
        { tool: "smbclient", cmd: "smbclient -L //<ip>/ -N", note: "Lista shares con sesión nula (-N = sin contraseña)." },
        { tool: "enum4linux-ng", cmd: "enum4linux-ng -A <ip>", note: "Usuarios, grupos, shares, política de password (si permite null session)." },
        { tool: "crackmapexec", cmd: "crackmapexec smb <ip>", note: "SO + firma + nombre de dominio de un vistazo." },
      ] },
      { label: "Qué buscar", body: "Dialecto SMBv1 habilitado (rojo), 'signing: disabled', shares con READ (probar acceso a uno propio/autorizado), nombre de dominio y lista de usuarios." },
      { label: "Cómo confirmar (no destructivo)", body: "Listar shares y, si hay lectura, abrir un share y ver el contenido (smbclient //<ip>/<share> -N). Para vulns gusano, usá SOLO el chequeo de detección de nmap (smb-vuln-ms17-010), NUNCA el módulo de explotación contra un objetivo en scope sin permiso de impacto." },
      { label: "Falsos positivos / notas", body: "smb-vuln-ms17-010 puede marcar 'LIKELY VULNERABLE' sin serlo (backports); confirmá la build exacta del SO. Un share visible no implica lectura: probá el acceso. Telnet/NetBIOS (139) vs SMB directo (445)." },
    ],
    reference: { label: "HackTricks — 139/445 SMB", url: "https://book.hacktricks.xyz/network-services-pentesting/pentesting-smb" },
  },
  {
    id: "snmp-161", glossary: "ports", title: "SNMP — 161 (UDP)", subtitle: "Simple Network Management Protocol",
    tags: ["snmp", "161", "community", "public"],
    summary: "Gestión de equipos de red. Riesgo enorme con community strings por defecto ('public'/'private'): filtra config, interfaces, procesos, a veces credenciales.",
    sections: [
      { label: "Riesgos comunes", items: ["Community 'public'/'private' por defecto.", "SNMPv1/v2c sin cifrado.", "Walk completo → info sensible de red."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -sU -p161 --script snmp-info,snmp-interfaces,snmp-sysdescr <ip>", note: "Info del sistema con community por defecto." },
        { tool: "snmpwalk", cmd: "snmpwalk -v2c -c public <ip>", note: "Walk con community 'public' (si responde, está abierto)." },
        { tool: "onesixtyone", cmd: "onesixtyone -c communities.txt <ip>", note: "Adivina community strings (lista estándar)." },
      ] },
      { label: "Qué buscar", body: "sysDescr (modelo/SO), tablas de interfaces, procesos, a veces credenciales en MIBs de equipos." },
      { label: "Falsos positivos / notas", body: "UDP: la ausencia de respuesta no garantiza que esté cerrado. v3 (cifrado/auth) no se 'camina' con community." },
    ],
  },
  {
    id: "ldap-389", glossary: "ports", title: "LDAP — 389 / 636 (TCP)", subtitle: "Directorio (AD/OpenLDAP)",
    tags: ["ldap", "389", "636", "active directory"],
    summary: "Servicio de directorio (Active Directory, OpenLDAP). Riesgo: bind anónimo que filtra usuarios, grupos y estructura del dominio.",
    sections: [
      { label: "Riesgos comunes", items: ["Anonymous bind con lectura del directorio.", "Enumeración de usuarios/grupos.", "Credenciales en atributos."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -p389,636 --script ldap-rootdse,ldap-search <ip>", note: "RootDSE (naming contexts) + búsqueda." },
        { tool: "ldapsearch", cmd: "ldapsearch -x -H ldap://<ip> -s base namingcontexts", note: "Bind anónimo: contextos base." },
      ] },
      { label: "Qué buscar", body: "namingContexts (dominio AD), si el bind anónimo lista objetos, atributos con info sensible." },
      { label: "Falsos positivos / notas", body: "RootDSE suele ser legible sin auth (no es vuln por sí solo); el hallazgo es poder LISTAR objetos del directorio." },
    ],
  },
  {
    id: "mssql-1433", glossary: "ports", title: "MSSQL — 1433 (TCP)", subtitle: "Microsoft SQL Server",
    tags: ["mssql", "1433", "sql server", "sa"],
    summary: "Base de datos de Microsoft. Riesgo: cuenta 'sa' con contraseña débil/por defecto y versiones sin parchear.",
    sections: [
      { label: "Riesgos comunes", items: ["'sa' con password débil.", "xp_cmdshell (RCE si se accede).", "Versiones viejas."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -p1433 --script ms-sql-info,ms-sql-ntlm-info <ip>", note: "Versión + info NTLM (dominio/host)." },
        { tool: "impacket", cmd: "impacket-mssqlclient <usuario>@<ip>   # con credenciales válidas", note: "Cliente para sesión autorizada." },
      ] },
      { label: "Qué buscar", body: "Versión/build exacta, info NTLM (nombre de host/dominio), si acepta auth SQL." },
      { label: "Falsos positivos / notas", body: "Probar 'sa'/credenciales = fuerza bruta (solo autorizado). Confirmá la build contra la matriz de soporte de Microsoft." },
    ],
  },
  {
    id: "mysql-3306", glossary: "ports", title: "MySQL / MariaDB — 3306 (TCP)", subtitle: "Base de datos",
    tags: ["mysql", "mariadb", "3306"],
    summary: "Base de datos. Riesgo: acceso desde internet (debería ser interno), root sin password y versiones viejas.",
    sections: [
      { label: "Riesgos comunes", items: ["Expuesta a internet (debería estar en red interna).", "root sin contraseña o con default.", "Versiones con CVEs."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -p3306 --script mysql-info,mysql-empty-password <ip>", note: "Versión + cuentas sin password." },
        { tool: "mysql", cmd: "mysql -h <ip> -u root -p   # con credenciales autorizadas", note: "Cliente para sesión autorizada." },
      ] },
      { label: "Qué buscar", body: "Versión/protocol, si root admite login remoto, cuentas sin password." },
      { label: "Falsos positivos / notas", body: "Muchas instalaciones limitan root a localhost (no remoto). Confirmá la versión real (banner)." },
    ],
  },
  {
    id: "rdp-3389", glossary: "ports", title: "RDP — 3389 (TCP)", subtitle: "Remote Desktop (Windows)",
    tags: ["rdp", "3389", "bluekeep"],
    summary: "Escritorio remoto de Windows. Riesgo: expuesto a internet (objetivo de brute-force/ransomware) y CVEs críticas (BlueKeep CVE-2019-0708).",
    sections: [
      { label: "Riesgos comunes", items: ["Expuesto a internet (brute-force, ransomware).", "BlueKeep (CVE-2019-0708) en sistemas viejos.", "NLA deshabilitado."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -p3389 --script rdp-ntlm-info,rdp-enum-encryption <ip>", note: "Info NTLM (host/dominio) + nivel de cifrado." },
        { tool: "rdesktop/xfreerdp", cmd: "xfreerdp /v:<ip>   # ver pantalla de login (autorizado)", note: "Confirmar que el servicio responde." },
      ] },
      { label: "Qué buscar", body: "Si NLA está deshabilitado, nombre de host/dominio (NTLM), nivel de cifrado." },
      { label: "Falsos positivos / notas", body: "BlueKeep solo afecta a Windows 7/2008 y anteriores sin parche. NO uses el módulo de explotación (puede tumbar el host) sin permiso explícito de impacto." },
    ],
  },
  {
    id: "postgres-5432", glossary: "ports", title: "PostgreSQL — 5432 (TCP)", subtitle: "Base de datos",
    tags: ["postgres", "postgresql", "5432"],
    summary: "Base de datos. Riesgo: expuesta a internet, 'postgres' con credenciales débiles, y RCE vía COPY/extensiones con cuenta admin.",
    sections: [
      { label: "Riesgos comunes", items: ["Expuesta a internet.", "postgres con password débil.", "pg_hba.mal configurado (trust)."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -p5432 --script pgsql-brute <ip>   # detección (autorizado)", note: "Banner + chequeo de credenciales (con permiso)." },
        { tool: "psql", cmd: "psql -h <ip> -U postgres   # con credenciales autorizadas", note: "Cliente para sesión autorizada." },
      ] },
      { label: "Qué buscar", body: "Si acepta conexión remota, versión, método de auth (trust = sin password)." },
      { label: "Falsos positivos / notas", body: "Por defecto Postgres escucha solo en localhost; expuesto = config explícita. Confirmá la versión." },
    ],
  },
  {
    id: "vnc-5900", glossary: "ports", title: "VNC — 5900+ (TCP)", subtitle: "Escritorio remoto",
    tags: ["vnc", "5900"],
    summary: "Escritorio remoto multiplataforma. Riesgo: sin contraseña o con contraseña débil (control total del equipo), tráfico sin cifrar.",
    sections: [
      { label: "Riesgos comunes", items: ["Sin autenticación (acceso directo al escritorio).", "Password débil de 8 chars (limitación de VNC clásico).", "Sin cifrado."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -p5900-5905 --script vnc-info,vnc-title <ip>", note: "Tipos de seguridad soportados + título." },
        { tool: "vncviewer", cmd: "vncviewer <ip>::5900   # ver si pide auth (autorizado)", note: "Confirmar si requiere contraseña." },
      ] },
      { label: "Qué buscar", body: "Security type 'None' (sin auth) = crítico, versión del servidor." },
      { label: "Falsos positivos / notas", body: "Conectar = acceso al equipo: solo con autorización. Algunos exponen 5800 (VNC sobre HTTP/Java)." },
    ],
  },
  {
    id: "redis-6379", glossary: "ports", title: "Redis — 6379 (TCP)", subtitle: "Almacén clave-valor en memoria",
    tags: ["redis", "6379", "nosql"],
    summary: "Base de datos en memoria. Por defecto SIN autenticación: si está expuesta, cualquiera lee/escribe y a veces logra RCE/persistencia.",
    sections: [
      { label: "Riesgos comunes", items: ["Sin auth por defecto (acceso total).", "Lectura de todos los datos.", "Escritura → posible RCE/persistencia (config write)."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -p6379 --script redis-info <ip>", note: "Versión + estado (si responde sin auth)." },
        { tool: "redis-cli", cmd: "redis-cli -h <ip> INFO   # ; luego: ACL WHOAMI / CONFIG GET *", note: "Si responde sin auth, está abierto. Solo LECTURA para confirmar." },
      ] },
      { label: "Qué buscar", body: "'requirepass' ausente (sin auth), versión, tamaño de datos. Confirmar con un comando de LECTURA (INFO), no de escritura." },
      { label: "Falsos positivos / notas", body: "Redis 6+ puede tener ACLs. NO uses CONFIG SET/escritura para 'probar' RCE en un objetivo en scope sin permiso de impacto: documentá el acceso sin auth y pará ahí." },
    ],
  },
  {
    id: "web-alt-8080", glossary: "ports", title: "Web alternativo — 8080 / 8443 / 8000 (TCP)", subtitle: "HTTP no estándar",
    tags: ["8080", "8443", "8000", "web", "proxy", "tomcat"],
    summary: "Web en puertos no estándar: paneles de administración, proxies, app servers (Tomcat/Jenkins/etc.). Suele tener menos controles que el 443 principal.",
    sections: [
      { label: "Riesgos comunes", items: ["Paneles de admin expuestos (Tomcat Manager, Jenkins, etc.).", "App server con default creds.", "Menos WAF/monitoreo que el sitio principal."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "httpx", cmd: "httpx -u <host>:8080 -title -tech-detect -status-code", note: "Vivo + título + tecnología." },
        { tool: "nmap", cmd: "nmap -sV -p8080,8443,8000 --script http-title,http-auth <ip>", note: "Título + si pide auth." },
      ] },
      { label: "Qué buscar", body: "Rutas conocidas (/manager/html, /jenkins, /actuator), tecnología del app server, login con default creds documentadas." },
      { label: "Falsos positivos / notas", body: "Tratar como la guía Web/OWASP. Probar default creds solo con autorización." },
    ],
  },
  {
    id: "elastic-9200", glossary: "ports", title: "Elasticsearch — 9200 / 9300 (TCP)", subtitle: "Motor de búsqueda / almacén",
    tags: ["elasticsearch", "9200", "kibana"],
    summary: "Motor de búsqueda y almacén de documentos. Históricamente expuesto SIN auth: filtra índices completos (datos, logs, a veces PII).",
    sections: [
      { label: "Riesgos comunes", items: ["Sin auth (X-Pack deshabilitado).", "Índices con datos sensibles/PII.", "Kibana asociado (5601) expuesto."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "curl", cmd: "curl http://<ip>:9200/   # ; luego /_cat/indices?v", note: "Si responde JSON sin auth, está abierto. Solo LECTURA de metadata." },
        { tool: "nmap", cmd: "nmap -p9200 --script http-title <ip>", note: "Detección del servicio." },
      ] },
      { label: "Qué buscar", body: "Versión en el JSON raíz, lista de índices (_cat/indices), si requiere auth. Confirmar con lectura de metadata, no descargar datos." },
      { label: "Falsos positivos / notas", body: "Versiones modernas traen seguridad por defecto. NO dumpees índices con PII: documentá el acceso sin auth y el nombre de los índices, sin extraer registros." },
    ],
  },
  {
    id: "mongo-27017", glossary: "ports", title: "MongoDB — 27017 (TCP)", subtitle: "Base de datos NoSQL",
    tags: ["mongodb", "27017", "nosql"],
    summary: "Base de datos NoSQL. Famosa por exposiciones sin autenticación: bases enteras accesibles desde internet.",
    sections: [
      { label: "Riesgos comunes", items: ["Sin auth (bind 0.0.0.0 sin --auth).", "Bases/colecciones con datos sensibles.", "Versiones viejas con CVEs."] },
      { label: "Cómo enumerarlo", cmds: [
        { tool: "nmap", cmd: "nmap -p27017 --script mongodb-info,mongodb-databases <ip>", note: "Versión + lista de bases (si está sin auth)." },
        { tool: "mongosh", cmd: "mongosh mongodb://<ip>:27017   # ; show dbs", note: "Si conecta sin credenciales, está abierto. Solo LECTURA." },
      ] },
      { label: "Qué buscar", body: "Si lista bases sin auth, versión, nombres de colecciones. Confirmar con 'show dbs', no extraer documentos." },
      { label: "Falsos positivos / notas", body: "Mongo moderno requiere auth por defecto. Documentá el acceso sin auth + nombres de bases, sin dumpear datos." },
    ],
  },
];

// ════════════════════════════════════════════════════════════════════════════
// GLOSARIO 2 — WEB / OWASP TOP 10
// ════════════════════════════════════════════════════════════════════════════
const WEB: GlossaryCard[] = [
  {
    id: "sqli", glossary: "web", title: "SQL Injection (SQLi)", subtitle: "Injection (A03)",
    tags: ["sqli", "sql", "injection", "sqlmap", "database"],
    summary: "La entrada del usuario se concatena en una consulta SQL sin sanitizar, permitiendo alterar la consulta: leer datos de otras tablas, bypass de login y, según permisos, RCE.",
    sections: [
      { label: "Cómo IDENTIFICAR candidatos", items: [
        "Parámetros que alimentan búsquedas/listados/login: ?id=, ?cat=, ?user=, filtros, orden (?sort=).",
        "También en headers (Cookie, User-Agent, Referer) y cuerpos JSON.",
        "Señal: un valor numérico o de texto que claramente consulta una base.",
      ] },
      { label: "Cómo CONFIRMAR (no destructivo)", items: [
        "Error-based: agregar una comilla simple ' y ver si rompe (error SQL) o cambia la respuesta.",
        "Boolean-based: comparar ' AND 1=1 vs ' AND 1=2 (misma vs distinta respuesta).",
        "Time-based (ciega): un payload que duerme N segundos retrasa la respuesta (confirma sin leer datos).",
        "Confirmación = cambio de comportamiento, NO exfiltrar datos reales del objetivo.",
      ] },
      { label: "Identificar el motor / versión de la DB", body: "Los errores delatan el motor (MySQL: 'You have an error in your SQL syntax'; MSSQL: 'Unclosed quotation'; Postgres: 'unterminated quoted string'; Oracle: 'ORA-'). La sintaxis de comentarios/concatenación y funciones de versión (version(), @@version) difieren por motor — sqlmap lo detecta solo." },
      { label: "Herramientas (uso responsable)", cmds: [
        { tool: "sqlmap", cmd: "sqlmap -u 'https://<host>/item?id=1' --batch --level=2 --risk=1", note: "Detección. SOLO contra objetivos AUTORIZADOS. Sin --dump masivo: confirmá la inyección y el motor, no exfiltres datos reales." },
        { tool: "sqlmap", cmd: "sqlmap -u '...' --technique=BT --current-db --current-user", note: "Identifica DB/usuario actuales (mínimo necesario para evidenciar)." },
      ] },
      { label: "Errores y falsos positivos", body: "Un WAF puede devolver 403/500 ante la comilla sin haber SQLi. Apps que reflejan el error pueden no ser inyectables. Diferencias de respuesta por caché o rate-limit confunden el boolean/time-based: repetí para descartar ruido." },
    ],
    reference: { label: "PortSwigger — SQL injection (labs)", url: "https://portswigger.net/web-security/sql-injection" },
  },
  {
    id: "bac-idor", glossary: "web", title: "Broken Access Control / IDOR", subtitle: "A01",
    tags: ["idor", "bola", "access control", "authorization", "privilege"],
    summary: "El servidor no verifica que el usuario tenga permiso sobre el recurso/acción que pide. Incluye IDOR (acceder a objetos de otro usuario cambiando un id) y escalada de privilegios.",
    sections: [
      { label: "Cómo IDENTIFICAR candidatos", items: [
        "IDs en la URL/cuerpo: /account/1234, ?invoice=987, UUIDs, GUIDs.",
        "Acciones administrativas accesibles por rol bajo (DELETE, /admin, banderas isAdmin).",
        "Endpoints que confían en datos del cliente para autorizar (campo role en el JWT/cookie/form).",
      ] },
      { label: "Cómo CONFIRMAR (no destructivo)", items: [
        "Con DOS cuentas propias (A y B): pedir el recurso de A estando logueado como B; si responde, es IDOR.",
        "Probar incrementar/decrementar el id hacia recursos PROPIOS de prueba, no de terceros reales.",
        "Cambiar método (GET→POST) o quitar el token y ver si igual responde.",
      ] },
      { label: "Errores y falsos positivos", body: "Un 200 con cuerpo vacío o 'genérico' no es acceso real. Verificá que los datos devueltos sean del OTRO usuario. No accedas a datos de víctimas reales: usá cuentas de prueba." },
    ],
    reference: { label: "PortSwigger — Access control", url: "https://portswigger.net/web-security/access-control" },
  },
  {
    id: "xss", glossary: "web", title: "Cross-Site Scripting (XSS)", subtitle: "Injection (A03)",
    tags: ["xss", "javascript", "reflected", "stored", "dom"],
    summary: "La aplicación refleja entrada del usuario en el HTML/JS sin escaparla, ejecutando script en el navegador de la víctima (robo de sesión, acciones en su nombre).",
    sections: [
      { label: "Cómo IDENTIFICAR candidatos", items: [
        "Parámetros que se reflejan en la página (buscadores, mensajes de error, nombres).",
        "Reflected (en la respuesta inmediata), Stored (queda guardado: comentarios, perfil), DOM (lo arma el JS del cliente).",
        "Señal: tu valor aparece tal cual en el HTML fuente.",
      ] },
      { label: "Cómo CONFIRMAR (no destructivo)", items: [
        "Inyectar un marcador inocuo único y verlo en el fuente: ¿se escapa (&lt;) o entra crudo (<)?",
        "Una prueba de ejecución mínima y PROPIA (un alert con tu identificador), nunca robar sesiones de usuarios reales.",
        "Para DOM: revisar sinks (innerHTML, document.write, eval) en el JS.",
      ] },
      { label: "Errores y falsos positivos", body: "Reflejo ≠ ejecución: si el contexto escapa o hay CSP estricta, no ejecuta. Frameworks modernos (React/Vue) escapan por defecto. Probá en el contexto real (atributo, script, HTML)." },
    ],
    reference: { label: "PortSwigger — Cross-site scripting", url: "https://portswigger.net/web-security/cross-site-scripting" },
  },
  {
    id: "ssrf", glossary: "web", title: "Server-Side Request Forgery (SSRF)", subtitle: "A10",
    tags: ["ssrf", "metadata", "169.254", "url"],
    summary: "La app hace una petición HTTP a una URL que controla el atacante, permitiendo alcanzar servicios internos (metadata cloud, paneles internos, puertos localhost).",
    sections: [
      { label: "Cómo IDENTIFICAR candidatos", items: [
        "Funciones que reciben una URL: webhooks, importadores, 'cargar desde URL', generadores de PDF/preview, avatares por URL.",
        "Parámetros tipo ?url=, ?image=, ?callback=, ?target=.",
      ] },
      { label: "Cómo CONFIRMAR (no destructivo)", items: [
        "Apuntar a un servidor de colaboración PROPIO (Burp Collaborator / un webhook tuyo) y ver si llega la petición.",
        "Si llega, probás (con autorización) destinos internos típicos: http://169.254.169.254/ (metadata cloud), http://localhost/.",
        "La confirmación es la interacción out-of-band, no exfiltrar secretos de la metadata real sin permiso.",
      ] },
      { label: "Errores y falsos positivos", body: "Que acepte la URL no implica SSRF: puede validar/allowlist. La petición puede partir de un proxy y no del backend objetivo. Filtros por esquema/host (file://, gopher://) cambian el alcance." },
    ],
    reference: { label: "PortSwigger — SSRF", url: "https://portswigger.net/web-security/ssrf" },
  },
  {
    id: "auth", glossary: "web", title: "Fallas de Autenticación", subtitle: "A07",
    tags: ["auth", "login", "brute force", "jwt", "session", "2fa"],
    summary: "Debilidades en login/sesión: credenciales débiles permitidas, enumeración de usuarios, JWT mal validado, 2FA evadible, reset de password inseguro.",
    sections: [
      { label: "Cómo IDENTIFICAR candidatos", items: [
        "Login sin rate-limit ni lockout; mensajes que diferencian 'usuario inexistente' de 'password incorrecta' (enumeración).",
        "Tokens JWT: revisar alg=none, firma no verificada, secretos débiles.",
        "Flujo de reset de password (token predecible, sin expiración), 2FA salteable.",
      ] },
      { label: "Cómo CONFIRMAR (no destructivo)", items: [
        "Enumeración: comparar respuesta/tiempo entre usuario válido e inválido (sin fuerza bruta masiva).",
        "JWT: decodificar (jwt.io) y testear manipulaciones contra una cuenta PROPIA.",
        "Reset: pedir reset de tu propia cuenta y analizar el token.",
      ] },
      { label: "Herramientas", cmds: [
        { tool: "jwt_tool", cmd: "jwt_tool <token> -T   # análisis/tampering de un token PROPIO", note: "Sobre tu sesión, no la de otros." },
      ] },
      { label: "Errores y falsos positivos", body: "Diferencias de timing por red, no por lógica. Rate-limits que aparecen tras N intentos. No hagas fuerza bruta contra cuentas reales: usá tus credenciales de prueba." },
    ],
    reference: { label: "PortSwigger — Authentication", url: "https://portswigger.net/web-security/authentication" },
  },
  {
    id: "cmdi", glossary: "web", title: "Command Injection (OS)", subtitle: "Injection (A03)",
    tags: ["command injection", "rce", "os", "ping"],
    summary: "La entrada llega a un comando del sistema operativo sin sanitizar, permitiendo ejecutar comandos arbitrarios en el servidor (RCE).",
    sections: [
      { label: "Cómo IDENTIFICAR candidatos", items: [
        "Funciones que invocan binarios: utilidades de red (ping/traceroute en un panel), conversores, 'exportar', diagnósticos.",
        "Parámetros con nombres de host/archivo que terminan en un comando.",
      ] },
      { label: "Cómo CONFIRMAR (no destructivo)", items: [
        "Time-based ciego: un separador + sleep (; sleep 5) que retrase la respuesta confirma ejecución sin leer nada.",
        "Out-of-band: hacer que el server resuelva/llame a un host PROPIO (Collaborator).",
        "NO ejecutes comandos destructivos ni leas archivos sensibles del objetivo: confirmá la ejecución y pará.",
      ] },
      { label: "Errores y falsos positivos", body: "Latencia de red puede imitar un time-based: repetí y comparpará. Allowlists de caracteres pueden bloquear separadores. WAF que filtra ';|&'." },
    ],
    reference: { label: "PortSwigger — OS command injection", url: "https://portswigger.net/web-security/os-command-injection" },
  },
  {
    id: "ssti", glossary: "web", title: "Server-Side Template Injection (SSTI)", subtitle: "Injection (A03)",
    tags: ["ssti", "template", "jinja", "twig", "rce"],
    summary: "La entrada se evalúa como plantilla del lado servidor (Jinja2, Twig, Freemarker), pudiendo ejecutar código y llegar a RCE.",
    sections: [
      { label: "Cómo IDENTIFICAR candidatos", items: [
        "Campos que se reflejan procesados: emails/plantillas personalizables, nombres que aparecen 'renderizados'.",
        "Apps en Python/PHP/Java/Node que arman vistas con datos del usuario.",
      ] },
      { label: "Cómo CONFIRMAR (no destructivo)", items: [
        "Probar una operación matemática en sintaxis de plantilla: si {{7*7}} (o ${7*7}) devuelve 49, evalúa server-side.",
        "El resultado (49) identifica el motor por su sintaxis; con eso buscás la metodología específica.",
        "Confirmá la evaluación; NO ejecutes RCE contra el objetivo sin permiso de impacto.",
      ] },
      { label: "Errores y falsos positivos", body: "Si 7*7 vuelve como texto '7*7', no hay evaluación (puede ser XSS, no SSTI). Distinguir motor: {{}} (Jinja/Twig) vs ${} (Freemarker/JSP)." },
    ],
    reference: { label: "PortSwigger — SSTI", url: "https://portswigger.net/web-security/server-side-template-injection" },
  },
  {
    id: "xxe", glossary: "web", title: "XML External Entity (XXE)", subtitle: "Injection (A03)",
    tags: ["xxe", "xml", "entity", "file disclosure"],
    summary: "Un parser XML procesa entidades externas definidas por el atacante, permitiendo leer archivos del servidor o forzar peticiones (SSRF vía XXE).",
    sections: [
      { label: "Cómo IDENTIFICAR candidatos", items: [
        "Endpoints que aceptan XML: SOAP, SAML, sitemaps, importadores, APIs que reciben Content-Type: application/xml.",
        "Subida de archivos que el server parsea (SVG, DOCX, XLSX son ZIP+XML).",
      ] },
      { label: "Cómo CONFIRMAR (no destructivo)", items: [
        "Out-of-band: definir una entidad externa que apunte a un host PROPIO (Collaborator) y ver si el parser lo llama.",
        "Para lectura local, probar un archivo inocuo/no sensible como prueba de concepto, no /etc/shadow ni secretos reales.",
      ] },
      { label: "Errores y falsos positivos", body: "Parsers modernos deshabilitan entidades externas por defecto (no vulnerable). Un error de XML no implica XXE. JSON no tiene XXE." },
    ],
    reference: { label: "PortSwigger — XXE injection", url: "https://portswigger.net/web-security/xxe" },
  },
  {
    id: "misconfig", glossary: "web", title: "Security Misconfiguration", subtitle: "A05",
    tags: ["misconfiguration", "headers", "debug", "default", "exposed"],
    summary: "Configuración insegura: paneles/archivos expuestos, modo debug en producción, headers de seguridad ausentes, default creds, métodos HTTP peligrosos.",
    sections: [
      { label: "Cómo IDENTIFICAR candidatos", items: [
        "Archivos sensibles: /.env, /.git/, /backup.zip, /phpinfo.php, /actuator, /server-status.",
        "Debug/stack traces en errores; directory listing; CORS permisivo (Access-Control-Allow-Origin: *).",
        "Headers ausentes: HSTS, CSP, X-Frame-Options.",
      ] },
      { label: "Cómo CONFIRMAR (no destructivo)", cmds: [
        { tool: "curl", cmd: "curl -sI https://<host>/   # revisar headers de seguridad", note: "Ver HSTS/CSP/X-Frame-Options." },
        { tool: "nuclei", cmd: "nuclei -u https://<host> -t http/exposures/   # archivos expuestos (autorizado)", note: "Detección de exposiciones por template." },
      ] },
      { label: "Errores y falsos positivos", body: "Un archivo que devuelve 200 puede ser una SPA que sirve index.html a todo (revisá el contenido real). CORS '*' sin credenciales es menos grave que con Allow-Credentials." },
    ],
    reference: { label: "OWASP — Security Misconfiguration", url: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/" },
  },
];

// ════════════════════════════════════════════════════════════════════════════
// GLOSARIO 3 — METODOLOGÍA DE RECON (workflow ordenado 1→9)
// ════════════════════════════════════════════════════════════════════════════
const RECON: GlossaryCard[] = [
  {
    id: "recon-1", glossary: "recon", order: 1, title: "1. Scope y reglas", subtitle: "Antes de tocar nada",
    tags: ["scope", "reglas", "brief", "rate-limit", "known issues"],
    summary: "Leé el brief, fijá in/out scope, y anotá rate-limit, User-Agent pedido, cuentas de prueba, known issues y 'expected behaviors'.",
    sections: [
      { label: "Por qué", body: "El scope y las reglas definen qué podés tocar y a qué ritmo. Lo de afuera de scope o lo ya reportado no paga y puede violar el programa." },
      { label: "Error a evitar", body: "Testear fuera de scope, o reportar lo que ya está en 'known issues' / 'expected behaviors'." },
    ],
    links: [],
  },
  {
    id: "recon-2", glossary: "recon", order: 2, title: "2. Enumeración pasiva de subdominios", subtitle: "Inventario (sin tocar al objetivo)",
    tags: ["subdominios", "subfinder", "crt.sh", "certspotter", "gau", "pasivo", "union"],
    summary: "Enumerá subdominios de forma pasiva como UNIÓN de fuentes: crt.sh + certspotter + subfinder + gau.",
    sections: [
      { label: "Por qué", body: "Ninguna fuente sola es completa; la unión cubre más activos. Pasivo = no tocás la infraestructura del objetivo." },
      { label: "Error a evitar", body: "Depender de una sola fuente: si cae (p.ej. crt.sh), faltan activos. El Crawler las corre como unión justamente por esto." },
      { label: "Comando típico", cmds: [{ tool: "subfinder", cmd: "subfinder -d <dominio> -all -silent", note: "Agrega múltiples fuentes pasivas." }] },
    ],
    links: [{ label: "DNS (zone transfer / AXFR)", card: "dns-53" }],
  },
  {
    id: "recon-3", glossary: "recon", order: 3, title: "3. Resolución y hosts vivos", subtitle: "Quedarse con lo que existe",
    tags: ["dnsx", "httpx", "resolver", "vivos", "alive"],
    summary: "Resolvé los subdominios (dnsx) y quedate con los que VIVEN (httpx): status, título, tecnología.",
    sections: [
      { label: "Por qué", body: "Solo los hosts vivos son superficie real. dnsx descarta los que no resuelven; httpx, los que no responden HTTP." },
      { label: "Error a evitar", body: "Testear nombres muertos (que no resuelven o no responden): tiempo perdido." },
      { label: "Pipeline típico", cmds: [{ tool: "dnsx + httpx", cmd: "subfinder -d <dominio> -silent | dnsx -silent | httpx -title -tech-detect -status-code", note: "Enumerar → resolver → vivos, en una línea." }] },
    ],
    links: [{ label: "HTTP/HTTPS", card: "http-80-443" }],
  },
  {
    id: "recon-4", glossary: "recon", order: 4, title: "4. Mapeo de superficie", subtitle: "Qué es cada host",
    tags: ["mapeo", "cms", "api", "panel", "staging", "tech"],
    summary: "Identificá QUÉ es cada host vivo: CMS, API, panel de admin, entorno de staging, una app distinta.",
    sections: [
      { label: "Por qué", body: "No todos los hosts valen igual. Un staging o un panel viejo suele tener menos controles y más bugs que la app principal." },
      { label: "Error a evitar", body: "Tratar todo igual y no marcar lo jugoso (staging, paneles, APIs, subdominios olvidados)." },
    ],
    links: [{ label: "Web alternativo / paneles (8080…)", card: "web-alt-8080" }],
  },
  {
    id: "recon-5", glossary: "recon", order: 5, title: "5. Descubrimiento de URLs y contenido", subtitle: "Endpoints, parámetros, JS",
    tags: ["gau", "katana", "gf", "urls", "crawl", "parametros", "wayback"],
    summary: "Descubrí URLs y contenido: gau (histórico de Wayback/CommonCrawl) + katana (crawl activo); filtrá con gf los parámetros interesantes (redirect/ssrf/sqli/xss).",
    sections: [
      { label: "Por qué", body: "Las URLs históricas y el crawl revelan endpoints, parámetros y rutas que no ves navegando. gf separa el ruido de los parámetros que valen la pena testear." },
      { label: "Error a evitar", body: "Ahogarse en miles de URLs sin filtrar. Filtrá por parámetros candidatos y por clase de vuln ANTES de testear." },
      { label: "Comandos típicos", cmds: [
        { tool: "gau", cmd: "gau <dominio> | tee urls.txt", note: "URLs históricas (Wayback / CommonCrawl / OTX), sin tocar al objetivo." },
        { tool: "katana", cmd: "katana -u https://<host> -d 3 -jc | tee -a urls.txt", note: "Crawl activo (autorizado); -jc parsea el JS para más endpoints." },
        { tool: "gf", cmd: "cat urls.txt | gf ssrf ; cat urls.txt | gf sqli ; cat urls.txt | gf redirect", note: "Filtra parámetros candidatos por clase de vuln." },
      ] },
    ],
    links: [{ label: "SSRF", card: "ssrf" }, { label: "SQL injection", card: "sqli" }],
  },
  {
    id: "recon-6", glossary: "recon", order: 6, title: "6. Objetivos jugosos", subtitle: "Atajos a alto impacto",
    tags: ["git", "env", "swagger", "admin", "graphql", "secrets", "js"],
    summary: "Buscá objetivos jugosos: paneles/archivos expuestos (.git, .env, swagger, admin, staging), JS con secretos, endpoints GraphQL, parámetros candidatos.",
    sections: [
      { label: "Por qué", body: "Son atajos a bugs de alto impacto: un .git filtra el código fuente; un .env, credenciales; un GraphQL mal expuesto, toda la API." },
      { label: "Error a evitar", body: "Pasar de largo el JS y los archivos de config: ahí suelen estar los secretos y los endpoints ocultos." },
    ],
    links: [{ label: "Security Misconfiguration (.git/.env/swagger)", card: "misconfig" }],
  },
  {
    id: "recon-7", glossary: "recon", order: 7, title: "7. Priorización", subtitle: "Dónde gastar el testing",
    tags: ["priorizar", "paga", "fresco", "tiempo"],
    summary: "Priorizá dónde gastar el testing manual: la clase de vuln que el programa PAGA, y la superficie fresca / menos cazada.",
    sections: [
      { label: "Por qué", body: "El tiempo es finito. Apuntá a lo que el programa paga y a lo que otros no miraron (activos nuevos, staging, APIs)." },
      { label: "Error a evitar", body: "Testear al azar — o reconear infinito sin pasar nunca a testear. Poné un límite de tiempo al recon." },
    ],
    links: [{ label: "Web / OWASP — elegir clase de vuln", card: "sqli" }],
  },
  {
    id: "recon-8", glossary: "recon", order: 8, title: "8. Testing manual", subtitle: "Acá salen los bugs",
    tags: ["testing", "manual", "owasp", "logica"],
    summary: "Andá a fondo en los objetivos elegidos (ver la guía Web/OWASP). El bug aparece probando la lógica de la app a mano, no en el recon.",
    sections: [
      { label: "Por qué", body: "El recon mapea; el bug aparece testeando la lógica a mano. Las herramientas automáticas no encuentran IDOR ni fallas de lógica de negocio." },
      { label: "Error a evitar", body: "Quedarse en el escaneo automático y no testear manualmente la lógica de la aplicación." },
    ],
    links: [
      { label: "SQL injection", card: "sqli" }, { label: "IDOR / Access control", card: "bac-idor" },
      { label: "XSS", card: "xss" }, { label: "SSRF", card: "ssrf" },
    ],
  },
  {
    id: "recon-9", glossary: "recon", order: 9, title: "9. Confirmar impacto y reportar", subtitle: "El entregable",
    tags: ["reporte", "impacto", "poc", "request", "response"],
    summary: "Confirmá el impacto y reportá: verificá el bug, documentá request/response reproducibles, y redactá un reporte claro (pasos, impacto, remediación).",
    sections: [
      { label: "Por qué", body: "Un bug sin impacto demostrable o sin pasos reproducibles no se paga (o baja de severidad). El reporte es el entregable real." },
      { label: "Error a evitar", body: "Reportar sin PoC reproducible, exagerar el impacto, o incluir datos de víctimas reales en vez de cuentas de prueba." },
    ],
    reference: { label: "HackerOne — calidad de reportes", url: "https://docs.hackerone.com/en/articles/8473602-quality-reports" },
  },
];

export const GLOSSARY: GlossaryCard[] = [...RECON, ...PORTS, ...WEB];
