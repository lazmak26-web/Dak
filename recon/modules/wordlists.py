"""Built-in wordlists and port presets. Custom files can replace any of them."""
from pathlib import Path

# Common TCP services, in the spirit of nmap's most-frequent list.
TOP_100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
    554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433,
    1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
    4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
    6001, 6379, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999,
    10000, 11211, 27017, 32768, 49152, 49153,
]

WEB_PORTS = [80, 81, 443, 591, 2082, 2083, 2086, 2087, 3000, 4443, 5000, 5601, 7001, 8000,
             8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 9443, 10000]

SUBS_EXTENDED = [
    "www", "www2", "mail", "mail2", "webmail", "smtp", "pop", "pop3", "imap", "mx", "mx1",
    "mx2", "ns", "ns1", "ns2", "ns3", "dns", "ftp", "sftp", "ssh", "vpn", "remote", "rdp",
    "gateway", "proxy", "api", "api2", "api-dev", "api-staging", "dev", "develop", "development",
    "test", "testing", "qa", "uat", "stage", "staging", "preprod", "prod", "beta", "alpha",
    "demo", "sandbox", "admin", "administrator", "panel", "cpanel", "whm", "dashboard",
    "portal", "intranet", "internal", "extranet", "corp", "office", "owa", "exchange",
    "autodiscover", "lync", "sip", "app", "apps", "m", "mobile", "shop", "store", "pay",
    "payment", "billing", "checkout", "blog", "news", "forum", "community", "support",
    "help", "helpdesk", "status", "docs", "wiki", "kb", "cdn", "static", "assets", "img",
    "images", "media", "files", "upload", "uploads", "download", "downloads", "s3", "storage",
    "backup", "git", "gitlab", "github", "bitbucket", "svn", "jenkins", "ci", "cd", "build",
    "jira", "confluence", "sonar", "nexus", "artifactory", "registry", "docker", "k8s",
    "kubernetes", "grafana", "kibana", "prometheus", "monitor", "monitoring", "nagios",
    "zabbix", "logs", "elastic", "search", "db", "database", "mysql", "postgres", "redis",
    "mongo", "sql", "auth", "login", "sso", "id", "accounts", "account", "my", "secure",
    "web", "web1", "web2", "server", "host", "cloud", "crm", "erp", "hr", "careers", "jobs",
    "partners", "events", "video", "chat", "calendar", "vpn2", "old", "new", "v1", "v2",
]

DIRS_EXTENDED = [
    "admin", "administrator", "admin.php", "login", "login.php", "signin", "dashboard",
    "panel", "cpanel", "console", "manager", "management", "api", "api/v1", "api/v2",
    "v1", "v2", "graphql", "swagger", "swagger-ui", "swagger.json", "openapi.json",
    "api-docs", "docs", "config", "configuration", "settings", "setup", "install",
    "backup", "backups", "bak", "old", "temp", "tmp", "test", "tests", "dev", "debug",
    "staging", "private", "secret", "hidden", "internal", "uploads", "upload", "files",
    "download", "downloads", "media", "static", "assets", "images", "img", "js", "css",
    "include", "includes", "lib", "vendor", "node_modules", "user", "users", "account",
    "accounts", "profile", "register", "signup", "logout", "auth", "oauth", "sso",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "humans.txt", ".well-known/security.txt",
    ".git/HEAD", ".git/config", ".gitignore", ".svn/entries", ".hg", ".env", ".env.bak",
    ".env.local", ".htaccess", ".htpasswd", ".DS_Store", "web.config", "config.php",
    "config.json", "config.yml", "wp-config.php.bak", "database.sql", "db.sql", "dump.sql",
    "backup.zip", "backup.tar.gz", "site.zip", "www.zip", "phpinfo.php", "info.php",
    "server-status", "server-info", "status", "health", "healthz", "metrics", "actuator",
    "actuator/health", "actuator/env", "wp-admin", "wp-login.php", "wp-content",
    "wp-includes", "wp-json", "xmlrpc.php", "administrator/index.php", "user/login",
    "phpmyadmin", "pma", "adminer.php", "jenkins", "grafana", "kibana", "solr", "jmx-console",
    "web-console", "cgi-bin", "shell", "cmd", "portal", "webmail", "mail", "blog", "shop",
    "cart", "checkout", "search", "feed", "rss", "error", "errors", "logs", "log",
    "trace", "elmah.axd", "Dockerfile", "docker-compose.yml", "package.json", "composer.json",
]


def load_wordlist(path):
    """Read a wordlist file: one entry per line, '#' comments and blanks skipped."""
    p = Path(path).expanduser()
    try:
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as exc:
        raise ValueError(f"Cannot read wordlist {p}: {exc.strerror or exc}") from None
    words, seen = [], set()
    for line in lines:
        word = line.strip()
        if word and not word.startswith("#") and word not in seen:
            seen.add(word)
            words.append(word)
    if not words:
        raise ValueError(f"Wordlist {p} is empty")
    return words


def with_extensions(paths, extensions):
    """Add path.ext variants for entries without an extension."""
    exts = [e.strip().lstrip(".") for e in extensions if e.strip()]
    if not exts:
        return list(paths)
    out = []
    for path in paths:
        out.append(path)
        last = path.rsplit("/", 1)[-1]
        if "." not in last:
            out.extend(f"{path}.{ext}" for ext in exts)
    return out
