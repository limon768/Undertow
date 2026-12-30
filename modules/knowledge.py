"""Single source of truth for UNDERTOW's baked-in attack-surface knowledge.

Everything here is hand-curated, self-contained data: no file is read, no
network touched, no external reference needed at runtime. The pipeline
modules import from here instead of each carrying their own copy, so adding
a stack or a dangerous path is a data edit in exactly one place.

Four blobs live here:

1. DANGEROUS_PATHS      — regex manifest of configuration-leak / admin-panel /
                          secret-file endpoints for Stage 5's content
                          discovery. Consumed by grading._grade_ffuf.
2. DESER_COOKIE_FORMATS — wire-format magic markers identifying untrusted-
                          deserialization surfaces in cookies. Consumed by
                          service_checks' passive cookie scan.
3. SSTI_ENGINE_HINTS    — template-engine confirmation mapping surfaced next
                          to the manual ssti.txt checklist in the report.
4. FRAMEWORK_PROFILES   — per-stack profiles: config file locations, passive
                          fingerprints (cookie/header/body markers), high-
                          value recon endpoints, and a bug-class susceptibility
                          profile. Consumed by Stage 2's fingerprinting and
                          Stage 10's per-stack manual test plan.
5. OAUTH_SIGNATURES / CLIENT_SIDE_JS_PATTERNS — Attack Surface Map signatures:
                          OAuth/SSO provider markers (Stage 2's homepage pass)
                          and client-side JS behavior patterns (postMessage
                          handlers, localStorage token read/write — Stage 6's
                          JS content scan).

Bug-class susceptibility uses 4 levels: "high" (no built-in mitigation /
frequent root cause), "moderate" (mitigable, common foot-gun), "low" (strong
built-in default), "n/a" (not applicable to that layer). Rationales are short
one-liners written for the tool's own report voice — they cite the concrete
mechanism, not generic advice.
"""
from __future__ import annotations

import re
from datetime import date
from dataclasses import dataclass, field
from typing import Literal

# ------------------------------------------------------------ vtype plumbing

# The 8 fixed vtype slots (never add a 9th without dropping/merging one).
VTYPE_SLOTS = ("secret", "misconfig", "takeover", "outdated", "tls", "access", "injection", "network")

Level = Literal["high", "moderate", "low", "conditional", "n/a"]

# Fixed bug-class order: susceptibility dicts iterate in this order so test
# plans come out priority-stable.
BUG_CLASSES = ("xss", "lfi", "ssti", "csrf", "sqli", "param", "ssrf", "idor", "authz", "client")

BUG_CLASS_LABELS = {
    "xss": "Cross-site scripting",
    "lfi": "Local file inclusion / path traversal",
    "ssti": "Server-side template injection",
    "csrf": "Cross-site request forgery",
    "sqli": "SQL injection",
    "param": "Parameter pollution / type confusion",
    "ssrf": "Server-side request forgery",
    "idor": "Insecure direct object references",
    "authz": "Missing per-route authorization",
    "client": "Client-side rendering concerns",
}

# Where each bug class lands if ever graded (test plan is manual-tier, but the
# mapping keeps the vocabulary coherent with the report's 8 vtype slots).
BUG_CLASS_VTYPES = {
    "xss": "injection", "lfi": "injection", "ssti": "injection", "sqli": "injection",
    "csrf": "misconfig", "param": "misconfig", "ssrf": "misconfig",
    "idor": "access", "authz": "access", "client": "misconfig",
}


# ------------------------------------------- Stage 6: JS secret patterns

# (name, severity, regex) fed to jsleak -t. jsleak compiles these with Go's RE2
# (no lookarounds or backreferences) and panics on a bad one. No "]" in names.
JS_SECRET_PATTERNS: list[tuple[str, str, str]] = [
    ("AWS access key ID", "high", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Google OAuth client secret", "high", r"GOCSPX-[0-9A-Za-z_\-]{28}"),
    # Often public by design; what matters is whether the key is restricted.
    ("Google API key", "low", r"AIza[0-9A-Za-z_\-]{35}"),
    ("GitHub token", "high", r"\b(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{82})"),
    ("GitLab token", "high", r"\bglpat-[0-9A-Za-z_\-]{20}"),
    ("Slack token", "high", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}"),
    ("Slack webhook", "high", r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+"),
    ("Stripe live secret key", "high", r"\b[sr]k_live_[0-9A-Za-z]{20,}"),
    ("SendGrid API key", "high", r"SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}"),
    ("Twilio API key SID", "medium", r"\bSK[0-9a-f]{32}\b"),
    ("Mailgun API key", "medium", r"\bkey-[0-9a-f]{32}\b"),
    ("npm token", "high", r"\bnpm_[0-9A-Za-z]{36}\b"),
    ("Private key", "high", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("Azure storage account key", "high", r"AccountKey=[0-9A-Za-z+/]{86}=="),
    ("Database connection string", "high", r"(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s\"'<>:@/]+:[^\s\"'<>@/]+@[^\s\"'<>]+"),
    ("JSON Web Token", "low", r"\beyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}"),
    ("Hardcoded credential assignment", "medium",
     r"(?i)(?:api_?key|client_?secret|secret_?key|access_?token|auth_?token|passw(?:or)?d)[\"']?\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']"),
]


# ------------------------------------------- Attack Surface Map signatures

# (provider, regex) over a homepage's HTML/headers (Stage 2's existing
# one-GET-per-host pass, see http_probe._native_profile_pass) — identifies
# which OAuth/SSO provider(s) a site federates auth to, for the report's
# Attack Surface Map "Authentication" section. Order doesn't matter, every
# match is kept (a site can federate to more than one provider).
OAUTH_SIGNATURES: list[tuple[str, re.Pattern]] = [
    ("Google", re.compile(r"accounts\.google\.com/o/oauth2|apis\.google\.com/js/platform", re.I)),
    ("Microsoft / Azure AD", re.compile(r"login\.microsoftonline\.com|login\.live\.com", re.I)),
    ("Okta", re.compile(r"[\w-]+\.okta(?:preview)?\.com", re.I)),
    ("Auth0", re.compile(r"[\w-]+\.auth0\.com", re.I)),
    ("AWS Cognito", re.compile(r"[\w-]+\.auth\.[\w-]+\.amazoncognito\.com|cognito-idp", re.I)),
    ("GitHub", re.compile(r"github\.com/login/oauth", re.I)),
    ("Facebook", re.compile(r"connect\.facebook\.net|facebook\.com/[\w.]+/dialog/oauth", re.I)),
    ("Apple", re.compile(r"appleid\.apple\.com/auth", re.I)),
    ("Generic OIDC", re.compile(r"/\.well-known/openid-configuration|response_type=code&|oauth2?/authorize", re.I)),
    ("SAML", re.compile(r"urn:oasis:names:tc:SAML|/saml/(?:login|sso|acs)\b", re.I)),
]

# Client-side JS behavior patterns for Stage 6's content scan (one GET per
# live JS URL, see js_analysis._scan_client_side_js). Each is a real security-
# relevant pattern in its own right: an unchecked postMessage handler (no
# origin check before acting on event.data) is a classic DOM-based trust
# issue; a token kept in localStorage (vs an HttpOnly cookie) is readable by
# any XSS on the same origin, raising the stakes of an otherwise "just" XSS
# finding. Reported as presence signals for the report/manual review, not
# auto-graded — telling a checked postMessage handler from an unchecked one
# needs reading the handler body, which a regex can't reliably do.
CLIENT_SIDE_JS_PATTERNS: dict[str, re.Pattern] = {
    "postmessage_handler": re.compile(r"addEventListener\(\s*[\"']message[\"']", re.I),
    "postmessage_origin_check": re.compile(r"\.origin\s*(?:===?|!==?)\s*[\"']|event\.origin", re.I),
    "localstorage_token_write": re.compile(
        r"localStorage\.setItem\(\s*[\"'][^\"']*(?:token|jwt|auth|session|access_?key|api_?key)[^\"']*[\"']", re.I),
    "localstorage_token_read": re.compile(
        r"localStorage\.getItem\(\s*[\"'][^\"']*(?:token|jwt|auth|session|access_?key|api_?key)[^\"']*[\"']", re.I),
    "sessionstorage_token": re.compile(
        r"sessionStorage\.(?:setItem|getItem)\(\s*[\"'][^\"']*(?:token|jwt|auth|session)[^\"']*[\"']", re.I),
}


# ------------------------------------------ Stage 10: unsupported software

# name -> (version regex, predicate on (major, minor) that is True once support
# has ended). Regexes cover httpx tech ("IIS:7.5"), Server headers
# ("Microsoft-IIS/7.5") and nmap "product/version" strings.
PHP_END_OF_SUPPORT = {(8, 2): date(2026, 12, 31), (8, 3): date(2027, 12, 31)}

UNSUPPORTED_SOFTWARE = {
    "Microsoft IIS": (r"(?:\bIIS[:/]|Microsoft-IIS/|Microsoft IIS httpd/)(\d+)\.(\d+)", lambda v: v < (10, 0)),
    "Apache HTTP Server": (r"(?:Apache/|Apache HTTP Server:|Apache httpd/)(\d+)\.(\d+)", lambda v: v < (2, 4)),
    "PHP": (r"\bPHP[:/](\d+)\.(\d+)", lambda v: v < (8, 2) or (v in PHP_END_OF_SUPPORT and date.today() > PHP_END_OF_SUPPORT[v])),
    # "Tomcat/Coyote JSP engine/1.1" is the connector version, so it must not match.
    "Apache Tomcat": (r"\bTomcat[:/](\d+)\.(\d+)", lambda v: v < (9, 0) or v == (10, 0)),
}


def unsupported_software(text: str) -> list[tuple[str, str]]:
    """[(name, "major.minor"), ...] for every end-of-support version in text."""
    out = []
    for name, (pattern, ended) in UNSUPPORTED_SOFTWARE.items():
        for major, minor in re.findall(pattern, text, re.IGNORECASE):
            hit = (name, f"{major}.{minor}")
            if ended((int(major), int(minor))) and hit not in out:
                out.append(hit)
    return out


# ---------------------------------------- Stage 10: dangerous-path manifest

# (path regex, default severity, vtype, title, rationale, {framework-substring: (sev, vtype, rationale)})
# Matched against ffuf-discovered paths exactly; framework-conditional entries
# override severity/vtype/rationale when the Stage 2 fingerprint confirms the
# stack (substring match, lowercased).
DANGEROUS_PATHS: list[tuple[str, str, str, str, str, dict[str, tuple[str, str, str]]]] = [
    (
        r"^/\.env(?:$|\.(?!(?:example|sample|dist)$)[^.]+)?$",
        "high", "secret", "Environment file (.env*) exposed",
        "Env files carry DB credentials and API keys; on Laravel the APP_KEY inside = session forgery + deserialization RCE.",
        {"laravel": ("critical", "secret", "Laravel confirmed fronting this host — .env leak exposes APP_KEY, which is session forgery + key-dependent RCE (CVE-2018-15133).")},
    ),
    (
        r"^/\.env\.example$|^/\.env\.sample$|^/\.env\.dist$", "low", "secret", "Env template (.env.example) exposed",
        "File variable names leak architecture hints even without real values.",
        {},
    ),
    (
        r"^/_ignition/", "critical", "outdated", "Laravel Ignition error page exposed",
        "_ignition/execute-solution is unauthenticated RCE on Ignition <2.5.2 (CVE-2021-3129).",
        {},
    ),
    (
        r"^/telescope$|^/telescope/|^/debugbar|^/horizon", "high", "access", "Laravel debug tool exposed in production",
        "Telescope/Debugbar expose requests, SQL, env, and scheduled jobs — massive premature info leakage.",
        {},
    ),
    (
        r"^/storage/logs/laravel\.log$", "high", "secret", "Laravel application log exposed",
        "laravel.log captures stack traces and often serialized error dumps with secrets.",
        {},
    ),
    (
        r"^/config/master\.key$|^/config/credentials\.yml\.enc$", "critical", "secret", "Rails credentials/master-key file exposed",
        "master.key unlocks credentials.yml.enc = full app secret store (DB, SES, tokens).",
        {},
    ),
    (
        r"^/config/database\.yml$|^/config/secrets\.yml$", "high", "secret", "Rails config file exposed",
        "database.yml/secrets.yml commonly carry production DB credentials.",
        {},
    ),
    (
        r"^/application\.properties$|^/application(-?(prod|production|dev))?\.(yml|yaml|properties)$|^/bootstrap\.yml$", "high", "secret", "Spring Boot config file exposed",
        "application*.yml/properties carry DB creds, actuator settings, and secrets.",
        {},
    ),
    (
        r"^/actuator/(env|heapdump)", "critical", "secret", "Spring Boot actuator env/heapdump exposed",
        "/env leaks all properties in plaintext; /heapdump dumps the whole JVM heap — both are credential goldmines.",
        {},
    ),
    (
        r"^/actuator/jolokia", "critical", "access", "Spring Boot Jolokia (JMX-over-HTTP) exposed",
        "MBean invocation through Jolokia is a known RCE chain with a 200-class payload.",
        {},
    ),
    (
        r"^/actuator/(trace|httptrace|configprops|beans|conditions|mappings|loggers|threaddump|metrics|info)$", "high", "access", "Spring Boot actuator endpoint exposed",
        "Actuator enumeration leaks routes, properties shape, requests (with session tokens in trace), and internals; /env-style endpoints chain to RCE on misconfigured setups.",
        {},
    ),
    (
        r"^/h2-console", "critical", "access", "H2 database console exposed",
        "Exposed H2 console is a documented unauthenticated RCE vector via JDBC URL.",
        {},
    ),
    (
        r"^/appsettings(\.(Production|Development|prod|dev))?\.(json|xml)$", "high", "secret", "ASP.NET Core config file exposed",
        "appsettings.json carries connection strings and signing keys.",
        {},
    ),
    (
        r"^/settings\.py$|^/local_settings\.py$", "high", "secret", "Django settings file exposed",
        "settings.py can leak SECRET_KEY (session forgery, pickle-session RCE) and DB creds.",
        {"django": ("critical", "secret", "Django confirmed — settings.py exposure leaks SECRET_KEY, which unlocks session forgery (pickle-session RCE on legacy backends).")},
    ),
    (
        r"^/\.git/(config|HEAD|index)|^/\.git/logs/HEAD$", "high", "misconfig", ".git directory exposed",
        "Source history/config may be fully downloadable (git-dumper) — high risk of credential/source disclosure.",
        {},
    ),
    (
        r"^/\.svn/|^/\.hg/|^/\.bzr/", "high", "misconfig", "Version-control metadata exposed",
        "SVN/Mercurial/Bazaar metadata leaks source layout and sometimes full tree contents.",
        {},
    ),
    (
        r"^/wp-config\.php", "critical", "secret", "wp-config.php exposed",
        "wp-config.php carries DB creds, salts, and sometimes FTP/S3 creds.",
        {},
    ),
    (
        r"^/configuration\.php$|^/sites/default/settings\.php$", "high", "secret", "CMS config file exposed",
        "Joomla configuration.php / Drupal settings.php carry DB credentials.",
        {},
    ),
    (
        r"^/(?:phpinfos?|php_info)(?:\.php)?$", "medium", "misconfig", "PHPInfo page exposed",
        "phpinfo() discloses PHP version, loaded modules, filesystem paths and environment variables.",
        {},
    ),
    (
        r"^/web\.config$", "medium", "misconfig", "IIS web.config exposed",
        "web.config can leak connection strings, custom app settings, and rewrite secrets.",
        {},
    ),
    (
        r"^/id_rsa$|^/id_rsa\.pub$|^/authorized_keys$", "critical", "secret", "SSH private key material exposed",
        "A world-readable id_rsa is immediate host compromise.",
        {},
    ),
    (
        r"^/\.bash_history$|^/\.zsh_history$", "high", "secret", "Shell history file exposed",
        "Shell history routinely contains typed passwords, tokens, and internal hostnames.",
        {},
    ),
    (
        r"^/\.npmrc$|^/\.pypirc$", "critical", "secret", "Package-registry credential file exposed",
        ".npmrc/.pypirc carry registry auth tokens for publishing right under a maintainer identity.",
        {},
    ),
    (
        r"^/debug/pprof", "high", "access", "Go pprof profiler exposed",
        "/debug/pprof exposes goroutines, heap, and CPU profiles — memory disclosure includes secrets and internal routes.",
        {},
    ),
    (
        r"^/_profiler|^/_wdt/", "critical", "access", "Symfony profiler exposed in production",
        "The profiler replays full requests/responses, SQL, and session data — treated as full compromise (also a known /_fragment RCE chain).",
        {},
    ),
    (
        r"^/__debug__/", "medium", "access", "Django debug toolbar exposed",
        "django-debug-toolbar leaks SQL, settings, and template render context.",
        {},
    ),
    (
        r"^/console$|^/console/", "high", "access", "Debug/admin console exposed",
        "Werkzeug debugger (/console) is instant RCE if the PIN is guessable from leaked machine info; WebLogic's /console is a default-credential target.",
        {},
    ),
    (
        r"^/CFIDE/administrator", "critical", "access", "Adobe ColdFusion admin exposed",
        "CFIDE admin has multiple unauth RCEs across versions (CVE-2023-26360 class).",
        {},
    ),
    (
        r"^/manager/html", "critical", "access", "Tomcat manager exposed",
        "Manager app accepts WAR upload — RCE with default/tomcat:tomcat or brute creds.",
        {},
    ),
    (
        r"^/phpmyadmin|^/adminer\.php$|^/pma/", "high", "access", "Database administration panel exposed",
        "phpMyAdmin/Adminer combine default creds, known version CVEs, and file-write RCE chains.",
        {},
    ),
    (
        r"^/hangfire", "high", "access", "Hangfire dashboard exposed",
        "Background-job dashboard is unauthenticated by default and can queue jobs.",
        {},
    ),
    (
        r"^/graphql|^/graphiql|^/playground$|^/altair", "medium", "access", "GraphQL endpoint exposed",
        "Check introspection ({__schema{types{name}}}) and query depth — full API map for follow-on testing.",
        {},
    ),
    (
        r"^/swagger|^/openapi\.json|^/api-docs|^/v3/api-docs|^/api/documentation$|^/docs$|^/redoc", "low", "access", "API documentation/schema exposed",
        "OpenAPI/Swagger enumerates every endpoint with parameter shapes — recon gift for the manual phase.",
        {"fastapi": ("info", "access", "FastAPI's /docs + /openapi.json are on by default and usually intentional — note for completeness.")},
    ),
    (
        r"^/_next/image|^/api/auth/", "medium", "misconfig", "Next.js image-optimizer / auth callback surface",
        "_next/image?url= is a live SSRF surface when unvalidated; /api/auth/* callbacks are open-redirect and state-bypass candidates.",
        {},
    ),
    (
        r"^/\.js\.map$|^/\.css\.map$", "medium", "secret", "Source map exposed",
        ".map reconstructs original source — secrets in comments and source paths leak.",
        {},
    ),
    (
        r"^/metrics$|^/healthz|^/health$|^/_health", "info", "misconfig", "Operational metrics/health endpoint exposed",
        "May leak internal URLs, versions, and hostnames; grade as exposure context.",
        {},
    ),
]


# ----------------------------- Stage 9: deser cookie wire-format fingerprints

# (label, regex over URL/Base64-decoded cookie value, rationale)
DESER_COOKIE_FORMATS: tuple[tuple[str, str, str], ...] = (
    ("Java serialized object", r"rO0AB",
     "Java ObjectOutputStream magic (Base64) — ysoserial gadget-chain surface"),
    (".NET serialized object", r"AAEAAAD",
     ".NET BinaryFormatter magic (Base64) — ysoserial.net gadget-chain surface"),
    ("PHP serialized object", r"O:\d+:",
     "PHP serialize() output — PHPGGC gadget-chain surface if user-reachable"),
    ("PHP serialized object", r"a:\d+:",
     "PHP serialize() output — PHPGGC gadget-chain surface if user-reachable"),
    ("Python pickle", r"gA[NR]",
     "Python pickle magic (Base64) — direct RCE primitive if deserialized server-side"),
    ("Ruby Marshal", r"BAg",
     "Ruby Marshal magic (Base64) — gadget-chain surface (CVE-2022-32224 class)"),
    ("Node node-serialize", r"_\$\$ND_FUNC\$\$_",
     "node-serialize function marker — known RCE primitive"),
    ("Python unsafe YAML", r"!!python/object",
     "Unsafe YAML deserialization marker (yaml.load without SafeLoader)"),
    ("Ruby unsafe YAML", r"!ruby/object",
     "Unsafe Ruby YAML deserialization marker (YAML.load, pre-Psych 4)"),
)


# ----------------------- Stage 11: template-engine confirmation (SSTI tier)

# (fingerprint substring lowercased, human phrase shown next to ssti.txt)
SSTI_ENGINE_HINTS: tuple[tuple[str, str], ...] = (
    ("flask", "Jinja2 (Flask)"),
    ("jinja", "Jinja2"),
    ("fastapi", "Jinja2 (if templating is used)"),
    ("uvicorn", "Jinja2 (if fastapi.templating is used)"),
    ("django", "Django templates (restricted SSTI — low risk)"),
    ("twig", "Twig"),
    ("symfony", "Twig (Symfony)"),
    ("laravel", "Blade (restricted SSTI — low risk)"),
    ("rails", "ERB"),
    ("ruby", "ERB"),
    ("spring", "Thymeleaf/FreeMarker/SpEL"),
    ("thymeleaf", "Thymeleaf"),
    ("freemarker", "FreeMarker"),
    ("velocity", "Velocity"),
    ("struts", "OGNL (Struts)"),
    ("express", "EJS/Pug (if server-rendered)"),
    ("pug", "Pug"),
    ("ejs", "EJS"),
    ("nunjucks", "Nunjucks"),
    ("coldfusion", "CFML tag injection"),
)


# ------------------------------- per-stack profiles (Stage 2 / Stage 10)

@dataclass(frozen=True)
class FrameworkProfile:
    """One server-side stack's recon knowledge.

    config_files : web paths worth confirming manually per engagement (and
                   forming the dangerous-path manifest's spine).
    fingerprints : passive evidence — cookie names, response headers, body /
                   URL markers. All matched case-insensitively.
    recon_endpoints : high-value URLs to check manually when the stack is
                   confirmed (dev tooling, profilers, schema exports).
    susceptibility : bug-class -> (level, rewritten rationale). Levels are
                   the homogenized 4-tier scale; iteration order follows
                   BUG_CLASSES so plans render stably.
    """
    key: str
    label: str
    config_files: tuple[str, ...] = ()
    cookies: tuple[str, ...] = ()
    # Regex form for cookies whose names embed an app-specific token (e.g.
    # Rails' "_{appname}_session") — matched with re.search on the evidence.
    cookie_patterns: tuple[str, ...] = ()
    headers: tuple[str, ...] = ()
    body_markers: tuple[str, ...] = ()
    recon_endpoints: tuple[str, ...] = ()
    susceptibility: dict[str, tuple[Level, str]] = field(default_factory=dict)


_node_suscept = {
    "xss": ("moderate", "Server-rendered or template-engine output is XSS-prone without sanitization; direct res.send markup is a daily foot-gun."),
    "lfi": ("high", "Native fs reads make traversal one unsanitized path away — file streaming is common in this stack."),
    "ssti": ("high", "Template output with unsanitized user input renders server-side in EJS/Pug/Handlebars."),
    "csrf": ("moderate", "No first-party CSRF protection; SameSite defaults absorb part of it, tokens remain mandatory for sensitive flows."),
    "sqli": ("moderate", "ORMs are the norm; raw errata behind helpers are the usual injection site."),
    "param": ("moderate", "Duplicate query parameters become arrays by default — a classic type-confusion sink."),
    "ssrf": ("moderate", "Outbound fetches are unrestricted by default; validate destinations."),
    "idor": ("high", "Object access needs explicit checks on every route."),
    "authz": ("high", "Per-route authorization is entirely manual; middleware gaps are the default finding."),
    "client": ("n/a", "Server framework; see the client-side engine where relevant."),
}

FRAMEWORK_PROFILES: dict[str, FrameworkProfile] = {
    "node": FrameworkProfile(
        key="node", label="Node.js",
        config_files=(".env", "config/", "index.js", "server.js"),
        headers=(),
        susceptibility=_node_suscept,
    ),
    "express": FrameworkProfile(
        key="express", label="Express.js",
        config_files=(".env", "config/", "app.js", "index.js"),
        recon_endpoints=("/api/*", "/graphql", "/health", "/metrics"),
        susceptibility=_node_suscept,
    ),
    "django": FrameworkProfile(
        key="django", label="Django (Python)",
        config_files=("settings.py", "local_settings.py", ".env", "urls.py", "wsgi.py", "asgi.py"),
        cookies=("csrftoken", "sessionid"),
        headers=("x-frame-options: deny",),
        recon_endpoints=("/admin/", "/admin/login/", "/__debug__/", "/static/admin/", "/silk/", "/api/schema/swagger-ui/"),
        susceptibility={
            "xss": ("low", "Auto-escaping is the template default; risk concentrates in mark_safe() misuse."),
            "lfi": ("low", "File serving is explicit and allowlisted by nature; risk sits in custom views."),
            "ssti": ("low", "The bundled template engine is logic-restricted; SSTI only enters with added Jinja2 integration."),
            "csrf": ("low", "Middleware-on by default; @csrf_exempt misuse is the classic bypass."),
            "sqli": ("moderate", "The ORM is safe by default, but raw Typed-SQL helpers (Trunc/Extract class) have shipped SQLi CVEs."),
            "param": ("moderate", "QuerySet ordering/filtering parameters have had injection CVEs — test unvalidated ordering."),
            "ssrf": ("moderate", "No SSRF-specific guard; outbound calls from views follow user URL patterns."),
            "idor": ("moderate", "Object permissions are optional; get_object_or_404 without ownership filtering is the common miss."),
            "authz": ("moderate", "Admin may be open, and per-view permissions are opt-in decorators."),
            "client": ("n/a", "Server framework."),
        },
    ),
    "rails": FrameworkProfile(
        key="rails", label="Ruby on Rails",
        config_files=("config/database.yml", "config/secrets.yml", "config/credentials.yml.enc", "config/master.key", "Gemfile", "config/routes.rb"),
        cookies=(),
        cookie_patterns=(r"_[\w]+_session",),  # "_{appname}_session" — appname-embedded
        headers=("x-runtime", "x-request-id"),
        body_markers=("authenticity_token", "we're sorry, but something went wrong"),
        recon_endpoints=("/rails/info/routes", "/rails/info/properties", "/rails/mailers", "/assets/*.js.map"),
        susceptibility={
            "xss": ("low", "Auto-escaping is on; risk concentrates on html_safe usage."),
            "lfi": ("moderate", "send_file/send_data with user paths is the recurring vector; render-file tricks (CVE-2019-5418 class) live here."),
            "ssti": ("moderate", "ERB.new(user_input).result executes — usually indirect, but real."),
            "csrf": ("low", "Built-in token with protect_from_forgery; skip-where patterns are the bypass."),
            "sqli": ("moderate", "Scoped helpers are safe; raw .where/.order/.find_by_sql are the injection sites."),
            "param": ("moderate", "Mass-assignment history — permit-list gaps remain the classic bug."),
            "ssrf": ("moderate", "No SSRF guard; user-supplied URLs in redirect_to / URI fetches deserve review."),
            "idor": ("moderate", "Strong params forbid parameters, not object ownership — controller-scoped scoping is manual."),
            "authz": ("moderate", "Authorization frameworks (Pundit/CanCan) are opt-in; bare controllers lack row-level checks."),
            "client": ("n/a", "Server framework."),
        },
    ),
    "laravel": FrameworkProfile(
        key="laravel", label="Laravel (PHP)",
        config_files=(".env", ".env.backup", ".env.production", "config/*.php", "composer.lock", "storage/logs/laravel.log"),
        cookies=("laravel_session", "xsrf-token"),
        headers=("x-powered-by: php",),
        body_markers=("whoops, looks like something went wrong",),
        recon_endpoints=("/telescope", "/horizon", "/_ignition/execute-solution", "/debugbar/open", "/nova"),
        susceptibility={
            "xss": ("moderate", "Blade escapes with {{ }} but {!! !!} is everywhere in real apps."),
            "lfi": ("moderate", "Storage facade is safe-ish; risk lives in custom file pipelines."),
            "ssti": ("low", "Blade compiles rather than interprets — low direct risk."),
            "csrf": ("low", "VerifyCsrfToken middleware is default; excluded-route lists are the gap."),
            "sqli": ("moderate", "QueryBuilder is safe, but DB::raw/whereRaw calls are frequent injection sites."),
            "param": ("low", "Validation is first-class; misses show up as karate-style type juggling."),
            "ssrf": ("moderate", "HTTP client has no default origin policy."),
            "idor": ("high", "Route model binding binds whatever the URL provides — scoping by owner is manual and often missed."),
            "authz": ("high", "Gates/policies are opt-in; without them any authed user is an admin."),
            "client": ("n/a", "Server framework."),
        },
    ),
    "spring": FrameworkProfile(
        key="spring", label="Spring Boot (Java)",
        config_files=("application.properties", "application.yml", "application-prod.yml", "bootstrap.yml", "logback-spring.xml"),
        cookies=("jsessionid",),
        headers=("x-application-context", "server: apache-coyote"),
        body_markers=("whitelabel error page",),
        recon_endpoints=("/actuator/env", "/actuator/heapdump", "/actuator/jolokia/*", "/actuator/mappings", "/h2-console", "/swagger-ui.html", "/v3/api-docs", "/error?trace=true"),
        susceptibility={
            "xss": ("moderate", "Template layer (Thymeleaf/FreeMarker) escapes by default; developers inline unescaped output too often."),
            "lfi": ("low", "Not idiomatic; static resource handling is the rare vector."),
            "ssti": ("moderate", "SpEL and FreeMarker templates exist in stack — user input reaching template evaluation is high-impact."),
            "csrf": ("low", "Spring Security includes it; disabled instances are the finding."),
            "sqli": ("moderate", "JPA is parameterized; JDBC String-built queries persist in real codebases."),
            "param": ("high", "Bean-style data binding is how Spring4Shell (CVE-2022-22965) happened — ClassLoader manipulation via binding is the to-test pattern."),
            "ssrf": ("moderate", "RestTemplate/WebClient calls with user URLs have no default policy; SSRF handling is app code."),
            "idor": ("high", "Repository lookups by ID need manual ownership checks."),
            "authz": ("moderate", "Spring Security config is centralized, but method-level authority like @PreAuthorize is opt-in per endpoint."),
            "client": ("n/a", "Server framework."),
        },
    ),
    "flask": FrameworkProfile(
        key="flask", label="Flask (Python)",
        config_files=("app.py", "config.py", "instance/config.py", ".env"),
        cookies=("session",),
        headers=("server: werkzeug", "server: gunicorn"),
        body_markers=(".ejw", "werkzeug debugger"),
        recon_endpoints=("/console", "/admin/", "/static/*"),
        susceptibility={
            "xss": ("moderate", "Jinja2 escapes, but |safe and Markup() appear constantly in apps."),
            "lfi": ("moderate", "send_file with user paths is a one-line classic."),
            "ssti": ("high", "render_template_string(user_input) is the canonical SSTI root hole — config leak to RCE via __globals__['os']."),
            "csrf": ("moderate", "No built-in CSRF; the common Flask-WTF extension is opt-in."),
            "sqli": ("moderate", "SQLAlchemy Core is safe; raw text() usage is the vector."),
            "param": ("low", "request.args/query forms are plain dicts; type confusion appears only in custom merging code."),
            "ssrf": ("moderate", "Outbound HTTP calls follow user input without a default origin policy — validate destinations."),
            "idor": ("moderate", "Blueprints carry no implicit scoping; ownership filtering is manual."),
            "authz": ("moderate", "before_request decorators / login_required opt-in per route."),
            "client": ("n/a", "Server framework."),
        },
    ),
    "fastapi": FrameworkProfile(
        key="fastapi", label="FastAPI (Python)",
        config_files=("main.py", "app/core/config.py", ".env", "requirements.txt"),
        headers=("server: uvicorn", "server: hypercorn"),
        recon_endpoints=("/docs", "/redoc", "/openapi.json", "/health", "/metrics"),
        susceptibility={
            "xss": ("low", "JSON-API centric; risk when HTML rendering is layered on."),
            "lfi": ("low", "Static mounts are opt-in and explicit."),
            "ssti": ("low", "Jinja2 optional; only when fastapi.templating is wired with user input."),
            "csrf": ("moderate", "No built-in CSRF guard — cookie-auth apps without a token origin check are exposed."),
            "sqli": ("moderate", "SQLAlchemy text() interpolations and f-string queries are the injection sites."),
            "param": ("moderate", "Pydantic validation is strict only when annotated — unvalidated routes accept anything."),
            "ssrf": ("moderate", "Async outbound calls (httpx) follow user input easily."),
            "idor": ("high", "Path params map directly to ORM lookups; per-record ownership checks are manual."),
            "authz": ("high", "Every route needs an explicit dependency for auth; the default is unauthenticated."),
            "client": ("n/a", "Server framework."),
        },
    ),
    "nextjs": FrameworkProfile(
        key="nextjs", label="Next.js",
        config_files=("next.config.js", ".env.production", "package.json"),
        headers=("x-powered-by: next.js",),
        body_markers=("__next_data__", "_next/static"),
        recon_endpoints=("/_next/image?url=", "/api/auth/*", "/_next/static/chunks/*.js"),
        susceptibility={
            "xss": ("low", "React escapes every value; direct DOM writes via dangerouslySetInnerHTML and javascript: hrefs remain the holes."),
            "lfi": ("n/a", "Not applicable at the framework layer."),
            "ssti": ("n/a", "React rendering, not string templates."),
            "csrf": ("moderate", "Framework has no default CSRF; protection belongs to auth libraries."),
            "sqli": ("n/a", "Data layer is app-side."),
            "param": ("low", "Routing params are typed."),
            "ssrf": ("high", "Server-side data fetches and middleware (CVE-2025-29927-class auth bypass, image-optimizer SSRF CVE-2024-34351) — test _next/image and server actions with user URLs."),
            "idor": ("moderate", "API routes are first-class — enumerate and check object access."),
            "authz": ("high", "Middleware auth has known bypass history; check subrequest header handling per version."),
            "client": ("moderate", "NEXT_PUBLIC_* envs intentionally publish values — audit for real secrets shipped to the browser."),
        },
    ),
    "nuxt": FrameworkProfile(
        key="nuxt", label="Nuxt (Vue SSR)",
        config_files=("nuxt.config.ts", ".env", "package.json"),
        headers=("x-powered-by: nuxt",),
        body_markers=("__nuxt__", "_nuxt/"),
        recon_endpoints=("/_nuxt/*", "/api/_content/*", "/__nuxt_devtools__/*", "/server/api/*"),
        susceptibility={
            "xss": ("low", "Vue escapes; v-html is the recurring hole."),
            "lfi": ("n/a", "Not applicable at the framework layer."),
            "ssti": ("n/a", "Compile-time templates."),
            "csrf": ("moderate", "Server routes have no built-in CSRF."),
            "sqli": ("n/a", "Data layer is app-side."),
            "param": ("low", "Typed composables reduce confusion."),
            "ssrf": ("high", "SSR server-side fetches hit /server/api/* — SSRF surface plus hydration-state disclosure of runtime config."),
            "idor": ("moderate", "Nitro server routes run unguarded by default."),
            "authz": ("high", "Server middleware is opt-in; full public access is the default."),
            "client": ("moderate", "runtimeConfig.public and __NUXT__ hydration payloads frequently ship secrets and full API responses to the client."),
        },
    ),
    "nestjs": FrameworkProfile(
        key="nestjs", label="NestJS",
        config_files=(".env", "nest-cli.json", "main.ts", "app.module.ts"),
        headers=("x-powered-by: express",),
        body_markers=('{"statuscode"',),
        recon_endpoints=("/api", "/api-docs", "/graphql", "/health"),
        susceptibility=_node_suscept,
    ),
    "aspnet": FrameworkProfile(
        key="aspnet", label="ASP.NET Core",
        config_files=("appsettings.json", "appsettings.Development.json", "appsettings.Production.json", "web.config"),
        cookies=("aspnetcore.antiforgery", "aspnetcore.session", "aspnet_sessionid"),
        headers=("x-powered-by: asp.net", "server: kestrel"),
        recon_endpoints=("/swagger", "/healthchecks-ui", "/hangfire", "/_vs/"),
        susceptibility={
            "xss": ("low", "Razor encodes by default; @Html.Raw is the classic bypass."),
            "lfi": ("low", "Not idiomatic; web.config is the exposure vector instead."),
            "ssti": ("low", "Razor compiles ahead of render — string-template injection isn't a live class here."),
            "csrf": ("low", "Antiforgery is built-in and default-on for form flows."),
            "sqli": ("low", "EF Core is parameterized; ADO.NET string-concat lives in legacy services."),
            "param": ("moderate", "Legacy WebForms/ViewState deserialization is the level-up centralize; core binding is typed."),
            "ssrf": ("moderate", "HttpClient calls; no framework policy."),
            "idor": ("moderate", "[Authorize] is attribute-level; object ownership untouched."),
            "authz": ("moderate", "Controller-level attributes without per-action tightening produce mixed exposure."),
            "client": ("low", "Secrets stay server-side unless leaked via appsettings or .pdb debug symbols."),
        },
    ),
    "go": FrameworkProfile(
        key="go", label="Go (net/http / Gin / Echo / Fiber)",
        config_files=(".env", "config.yaml", "go.mod"),
        headers=("server: fiber",),
        recon_endpoints=("/debug/pprof/", "/debug/pprof/goroutine?debug=2", "/debug/pprof/heap", "/metrics", "/healthz"),
        susceptibility={
            "xss": ("moderate", "text/template vs html/template swapping is a one-import XSS hole."),
            "lfi": ("high", "filepath.Join doesn't defeat traversal — Clean+prefix checks are manual and often skipped."),
            "ssti": ("n/a", "Templates compile; injection only via misusing html pipeline flags."),
            "csrf": ("moderate", "No first-party CSRF in stdlib or popular routers."),
            "sqli": ("low", "database/sql is parameterized by convention."),
            "param": ("moderate", "json.Unmarshal type confusion in permissive structs."),
            "ssrf": ("high", "http.Get(userURL) is idiomatic — SSRF is the default outcome without validation."),
            "idor": ("high", "Handlers receive raw path ids; object ownership is app code."),
            "authz": ("high", "Middleware is manual wiring; route-level gaps are normal."),
            "client": ("n/a", "Server framework."),
        },
    ),
    "symfony": FrameworkProfile(
        key="symfony", label="Symfony (PHP)",
        config_files=(".env", ".env.local", "config/packages/*", "config/services.yaml", "composer.lock"),
        cookies=("sf_redirect",),
        headers=("x-debug-token", "x-debug-token-link"),
        recon_endpoints=("/_profiler/", "/_profiler/phpinfo", "/app_dev.php", "/_wdt/*", "/_fragment"),
        susceptibility={
            "xss": ("moderate", "Twig escapes; raw filters and Twig temp-string tricks persist."),
            "lfi": ("low", "Framework mediates paths."),
            "ssti": ("moderate", "Twig SSTI where user input reaches template strings."),
            "csrf": ("low", "Forms bundle tokens; API paths commonly skip."),
            "sqli": ("moderate", "Doctrine is safe; DQL string interpolation is the vector."),
            "param": ("low", "Typed routing + validation."),
            "ssrf": ("moderate", "No default outbound policy."),
            "idor": ("moderate", "Voters are opt-in per entity class."),
            "authz": ("moderate", "Security annotations controllerside; miss on new endpoints is normal."),
            "client": ("n/a", "Server framework."),
        },
    ),
    "struts": FrameworkProfile(
        key="struts", label="Apache Struts 2 (legacy Java)",
        config_files=("struts.xml", "struts.properties", "web.xml", "pom.xml"),
        body_markers=(".action", "struts", "org.apache.struts"),
        recon_endpoints=(),
        susceptibility={
            "xss": ("moderate", "Old tag implementations; OGNL in messages."),
            "lfi": ("moderate", "File upload params historically traversal-prone (CVE-2023-50164 class)."),
            "ssti": ("high", "OGNL evaluation is the design itself — Content-Type OGNL RCE (CVE-2017-5638) and namespace injection (CVE-2018-11776) live here."),
            "csrf": ("moderate", "Token interceptor exists but is rarely wired consistently."),
            "sqli": ("moderate", "Value-stack param injection reaching queries."),
            "param": ("high", "OGNL double-evaluation (CVE-2020-17530 class) — test parameter-name injection."),
            "ssrf": ("moderate", "redirect/redirectAction params (CVE-2013-2251) are SS-redirect/RCE vectors."),
            "idor": ("moderate", "Actions expose domain objects directly."),
            "authz": ("moderate", "Interceptor stacks vary per package; defaults are permissive."),
            "client": ("n/a", "Server framework."),
        },
    ),
    "coldfusion": FrameworkProfile(
        key="coldfusion", label="Adobe ColdFusion (legacy)",
        config_files=("neo-runtime.xml", "neo-security.xml", "password.properties", "Application.cfc"),
        cookies=("cfid", "cftoken"),
        headers=("server: jrun",),
        body_markers=(".cfm", "coldfusion"),
        recon_endpoints=("/CFIDE/administrator/", "/CFIDE/administrator/enter.cfm", "/CFIDE/componentutils/", "/CFIDE/adminapi/", "/cf_scripts/"),
        susceptibility={
            "xss": ("moderate", "Tag-based rendering; user input in CFML output is common."),
            "lfi": ("high", "Historic admin LFI (CVE-2010-2861 class) and file handling — null-byte and include tricks persist."),
            "ssti": ("moderate", "CFML tag injection via user input reaches evaluate paths."),
            "csrf": ("moderate", "No default token enforcement."),
            "sqli": ("high", "cfqueryparam is opt-in — legacy code paths are riddled with concatenation."),
            "param": ("low", "Scope-based resolution; URL/FORM mixing is the historic quirk."),
            "ssrf": ("moderate", "Tag-driven HTTP fetches (cfhttp) with user URLs."),
            "idor": ("moderate", "Admin API exposure compounds object access."),
            "authz": ("high", "Admin consoles and adminapi have documented unauth bypass history (CVE-2013-0632, CVE-2023-26360)."),
            "client": ("n/a", "Server framework."),
        },
    ),
}


def match_profiles(evidence: str) -> list[FrameworkProfile]:
    """Return profiles whose passive fingerprints appear in `evidence`
    (lowercase haystack of cookies + headers + body/text + existing tech list).

    Cookies match as whole tokens (non-word boundaries on both sides) so
    "laravel_session" doesn't literally also fire "rails"/"flask" via the
    generic substring "session"; header and body markers match as lowercase
    substrings because they're multi-word phrase fingerprints by nature."""
    ev = (evidence or "").lower()

    def cookie_hit(cookie: str) -> bool:
        pat = rf"(?<![\w.-]){re.escape(cookie)}(?![\w-])"
        return re.search(pat, ev) is not None

    def pattern_hit(pattern: str) -> bool:
        try:
            return re.search(pattern, ev) is not None
        except re.error:
            return False

    out = []
    for profile in FRAMEWORK_PROFILES.values():
        hits = (
            any(cookie_hit(c) for c in profile.cookies)
            or any(pattern_hit(p) for p in profile.cookie_patterns)
            or any(h in ev for h in profile.headers)
            or any(m in ev for m in profile.body_markers)
        )
        if hits:
            out.append(profile)
    return out


def priority_classes(profile: FrameworkProfile) -> list[tuple[str, Level, str]]:
    """Bug classes for one stack, test-priority ordered: high first, then
    moderate, then conditional/low markers — n/a dropped."""
    order = {"high": 0, "moderate": 1, "conditional": 2, "low": 3}
    entries = [(cls, lvl, why) for cls, (lvl, why) in profile.susceptibility.items() if lvl in order]
    entries.sort(key=lambda e: (order[e[1]], BUG_CLASSES.index(e[0])))
    return entries

# Front-end libraries served by the target. (label, URL pattern, banner pattern
# capturing the version, first version that is not flagged or None when every
# release is unsupported, rationale)
JS_LIBRARIES: tuple[tuple[str, str, str, tuple[int, ...] | None, str], ...] = (
    ("AngularJS", r"angular(?!-?material)", r"(?:@license AngularJS\s*\*?\s*v|AngularJS v)(\d+\.\d+\.\d+)", None,
     "AngularJS 1.x reached end of support in January 2022 and receives no security fixes."),
    ("jQuery", r"jquery(?![-.]?(ui|mobile|validat|migrate))", r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)", (3, 5, 0),
     "jQuery before 3.5.0 has cross-site scripting flaws (CVE-2020-11022, CVE-2020-11023)."),
    ("Bootstrap", r"bootstrap", r"Bootstrap v(\d+\.\d+\.\d+)", (3, 4, 1),
     "Bootstrap before 3.4.1 has cross-site scripting flaws (CVE-2019-8331)."),
    ("Lodash", r"lodash", r"(?:lodash[^\n]{0,40}?|VERSION = ['\"])(\d+\.\d+\.\d+)", (4, 17, 21),
     "Lodash before 4.17.21 has command injection through templates (CVE-2021-23337)."),
    ("Moment.js", r"moment", r"(?://! version : |moment\.version = ['\"])(\d+\.\d+\.\d+)", (2, 29, 4),
     "Moment.js before 2.29.4 has a denial-of-service flaw (CVE-2022-31129)."),
)
