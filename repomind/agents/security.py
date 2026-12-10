"""Security agent: secret scanning (gitleaks + patterns), Bandit, AST checks for
injection, password storage, sensitive logging, insecure configuration,
prompt injection surfaces and container hardening."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ..models import AgentResult, Kind, Severity
from .base import Agent, AuditContext, call_name

SECRET_PATTERNS = {
    "AWS access key": r"AKIA[0-9A-Z]{16}",
    "GitHub token": r"gh[pousr]_[A-Za-z0-9]{36,}",
    "OpenAI key": r"sk-(proj-)?[A-Za-z0-9_-]{32,}",
    "Anthropic key": r"sk-ant-[A-Za-z0-9_-]{32,}",
    "Google API key": r"AIza[0-9A-Za-z_-]{35}",
    "Slack token": r"xox[baprs]-[A-Za-z0-9-]{10,}",
    "Stripe key": r"sk_live_[0-9a-zA-Z]{24,}",
    "Private key": r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "Hard-coded credential": r"(?i)\b(password|passwd|secret|api_key|apikey|secret_key|access_token|auth_token)\b\s*[:=]\s*['\"][^'\"\s{}$<>]{8,}['\"]",
}
PLACEHOLDER = re.compile(r"(?i)(change.?me|your[_-]|example|placeholder|dummy|xxx+|\*\*\*|test|fake|sample|<.*>|\$\{|os\.environ|getenv|process\.env)")
SENSITIVE = re.compile(r"(?i)(password|passwd|secret|token|api_key|apikey|authorization|credit_card|ssn)")
SQL_WORDS = re.compile(r"(?i)\b(select|insert|update|delete)\b.+\b(from|into|set|where)\b")
BANDIT_MAP = {"B105": "secrets", "B106": "secrets", "B107": "secrets", "B608": "injection", "B602": "injection",
              "B605": "injection", "B604": "injection", "B307": "injection", "B102": "injection", "B301": "insecure_config",
              "B506": "insecure_config", "B501": "insecure_config", "B201": "insecure_config", "B104": "insecure_config",
              "B303": "password_storage", "B324": "password_storage", "B311": "insecure_config", "B108": "insecure_config"}


def tool(name: str) -> str | None:
    """Locate a CLI tool on PATH or next to the running interpreter (virtualenv bin/)."""
    found = shutil.which(name)
    if found:
        return found
    local = Path(sys.executable).parent / name
    return str(local) if local.exists() else None


def _run(cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


class SecurityAgent(Agent):
    name = "security"
    category = "security"
    llm_focus = ("Find exploitable security weaknesses: broken access control and IDOR, injection, SSRF, path "
                 "traversal, insecure deserialization, auth/session flaws, cross-tenant data access, secrets "
                 "exposure, and prompt injection where untrusted text reaches a model with tool access. Only report "
                 "issues with a concrete code location and a plausible exploit path.")
    llm_queries = ["user_id owner query filter get by id", "execute sql query f-string", "open path file upload filename",
                   "requests.get url fetch", "jwt decode verify token secret", "prompt tool user input"]
    llm_parameters = ["access_control"]

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        idx = ctx.idx
        tools_used = []

        # ---- secrets -----------------------------------------------------
        secrets: dict[tuple[str, int], tuple[str, str]] = {}
        if tool("gitleaks"):
            tools_used.append("gitleaks")
            for path, line, rule, src in self._gitleaks(ctx):
                secrets[(path, line)] = (rule, src)
        for label, rx in SECRET_PATTERNS.items():
            for f, ln, text in idx.text_search(rx, include_tests=True, limit=40):
                if label == "Hard-coded credential" and PLACEHOLDER.search(text):
                    continue
                secrets.setdefault((f, ln), (label, "tool:pattern"))
        env_committed = [p for p in idx.configs if re.search(r"(^|/)\.env(\.(local|prod|production|dev|development|staging))?$", p)]
        for p in env_committed:
            for i, line in enumerate(idx.configs[p].splitlines(), 1):
                m = re.match(r"\s*(?:export\s+)?(\w*(SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)\w*)\s*=\s*['\"]?([^'\"\s#]*)", line, re.I)
                if m and len(m.group(3)) >= 8 and not PLACEHOLDER.search(m.group(3)) and not re.fullmatch(r"(?i)changethis|secret|password\d*", m.group(3)):
                    secrets.setdefault((p, i), (f"Real-looking {m.group(1)} in committed {p}", "tool:pattern"))
        res.facts["committed_env_files"] = env_committed
        def non_prod(f: str) -> bool:
            return bool(re.search(r"(test|spec|fixture|example|sample|mock|demo|tutorial)", f, re.I)) or f.endswith((".md", ".rst", ".txt")) \
                or (f in idx.files and idx.files[f].non_production) or bool(re.match(r"docs?/", f))
        ranked = sorted(secrets.items(), key=lambda kv: non_prod(kv[0][0]))       # production hits first
        real = sum(1 for (f, _ln) in secrets if not non_prod(f))
        for (f, ln), (label, src) in ranked[:15]:
            in_test = non_prod(f)
            res.find("secrets", f"{label} in {f}", Severity.low if in_test else Severity.critical,
                     "A credential-like value is committed to the repository" + (" (test, example or documentation file)." if in_test else
                     ". Anyone with read access, and the full git history, has it."),
                     "Revoke and rotate the credential, remove it from history, and load it from the environment or a secret manager.",
                     [ctx.ev(f, ln)], source=src, confidence=0.9 if src != "tool:pattern" else 0.8)
        res.assess("secrets", max(0, 95 - 35 * real - min(10, len(secrets) - real)),
                   f"{len(secrets)} secret candidates ({real} outside tests); scanners: {', '.join(tools_used + ['patterns'])}.")

        # ---- bandit ------------------------------------------------------
        bandit_by_param: dict[str, int] = {}
        if idx.py_ast and tool("bandit"):
            tools_used.append("bandit")
            for issue in self._bandit(ctx):
                param = BANDIT_MAP.get(issue["test_id"])
                if not param or issue["issue_confidence"] == "LOW":
                    continue
                rel = issue["filename"]
                if idx.files.get(rel) and idx.files[rel].non_production:
                    continue
                bandit_by_param[param] = bandit_by_param.get(param, 0) + 1
                if param == "secrets":
                    continue  # covered by the secret scanners above
                sev = {"HIGH": Severity.high, "MEDIUM": Severity.medium}.get(issue["issue_severity"], Severity.low)
                res.find(param, f"{issue['test_name']} ({issue['test_id']})", sev, issue["issue_text"],
                         f"See {issue.get('more_info', 'Bandit documentation')}.", [ctx.ev(rel, issue["line_number"])],
                         source="tool:bandit", confidence={"HIGH": 0.95, "MEDIUM": 0.8}.get(issue["issue_confidence"], 0.6))

        # ---- injection (AST) ------------------------------------------------
        inj = 0
        for path, tree in idx.py_ast.items():
            if idx.files[path].non_production:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    nm = call_name(node)
                    if re.search(r"(execute|executemany|executescript|raw|text|read_sql|query)$", nm) and node.args:
                        arg = node.args[0]
                        dynamic = isinstance(arg, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in arg.values) or \
                            isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)) or \
                            isinstance(arg, ast.Call) and call_name(arg).endswith(".format")
                        src = ast.unparse(arg) if dynamic else ""
                        if dynamic and SQL_WORDS.search(src):
                            inj += 1
                            res.find("injection", f"SQL built from string interpolation in `{nm}`", Severity.high,
                                     "Query text is assembled from variables; attacker-controlled values can change the query.",
                                     "Use parameterised queries (placeholders + parameters) or the ORM's query builder.",
                                     [ctx.ev(path, node.lineno)], confidence=0.85)
                    if nm in {"eval", "exec"} and node.args and not isinstance(node.args[0], ast.Constant):
                        inj += 1
                        res.find("injection", f"Dynamic `{nm}` of non-constant input", Severity.high,
                                 "Executing dynamic strings allows arbitrary code execution if any part is user-controlled.",
                                 "Remove eval/exec; parse data with json/ast.literal_eval or a safe interpreter.",
                                 [ctx.ev(path, node.lineno)], confidence=0.8)
        js_inj = idx.text_search(r"(query|execute|raw)\(\s*`[^`]*\$\{[^`]*\b(SELECT|INSERT|UPDATE|DELETE|WHERE)\b", include_configs=False, limit=10) + \
            idx.text_search(r"(query|execute|raw)\(\s*`[^`]*\b(SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^`]*\$\{", include_configs=False, limit=10)
        for f, ln, _ in js_inj[:5]:
            inj += 1
            res.find("injection", "SQL template literal with interpolation", Severity.high,
                     "Values are interpolated directly into SQL text.", "Use parameter placeholders.", [ctx.ev(f, ln)], confidence=0.85)
        n_inj = inj + bandit_by_param.get("injection", 0)
        res.assess("injection", max(5, 95 - 25 * n_inj), f"{n_inj} injection-prone call sites (AST + Bandit).")

        # ---- access control ---------------------------------------------
        id_routes = [r for r in ctx.routes if re.search(r"\{\w*id\}|:\w*id\b|<\w*:?\w*id>", r.path, re.I)]
        owner_checks = idx.text_search(r"(owner_id|user_id|created_by|tenant_id|org_id)\s*(==|=)|\.filter\(.*(user|owner|tenant|org)|current_user\.(id|org)", include_configs=False, limit=50)
        if id_routes:
            res.assess("access_control", 50 + min(40, 5 * len(owner_checks)),
                       f"{len(id_routes)} routes fetch resources by id; {len(owner_checks)} ownership/tenant filters found.")
            if not owner_checks:
                res.find("access_control", "Resources fetched by id without ownership checks", Severity.high,
                         "Endpoints accept object ids but no ownership or tenant filter was found; users may read or modify "
                         "other users' objects (IDOR).", "Scope every lookup by the authenticated principal or tenant.",
                         [ctx.ev(r.file, r.line) for r in id_routes[:3]], confidence=0.55)
        else:
            res.assess("access_control", 70 if ctx.routes else None, "No id-addressed resources found.")

        # ---- dependencies --------------------------------------------------
        manifests = ctx.repo.manifests
        unpinned = 0
        for m in manifests:
            if re.search(r"requirements.*\.txt$", m):
                text = (ctx.repo.path / m).read_text(errors="replace")
                lines = [ln.split("#")[0].strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith(("#", "-"))]
                unpinned += sum(1 for ln in lines if not re.search(r"(==|~=|<=|<|>=)", ln))
        locked = bool(ctx.repo.lockfiles)
        audit = idx.has(r"pip-audit|safety check|npm audit|snyk|dependabot|renovate|trivy|osv-scanner|grype", include_configs=True)
        dep_score = (60 if manifests else 40) + (20 if locked else 0) + (15 if audit else 0) - min(30, 3 * unpinned)
        res.assess("dependencies", dep_score, f"Lockfiles: {', '.join(ctx.repo.lockfiles[:3]) or 'none'}; {unpinned} unpinned "
                   f"requirements; automated vulnerability scanning {'configured' if audit else 'not configured'}. "
                   "Known-CVE lookup not performed (offline audit).")
        if manifests and not audit:
            res.find("dependencies", "No automated dependency vulnerability scanning", Severity.low,
                     "Vulnerable transitive dependencies are not detected automatically.",
                     "Enable Dependabot/Renovate and run pip-audit / npm audit in CI.", kind=Kind.absence, confidence=0.7)

        # ---- password storage ---------------------------------------------
        weak = idx.text_search(r"(md5|sha1|sha256)\([^)]*(password|passwd|pwd)|hashlib\.(md5|sha1|sha256)\(.*pass", include_configs=False, limit=10)
        strong = idx.has(r"bcrypt|argon2|scrypt|pbkdf2|passlib|make_password|werkzeug\.security|hashpw", include_configs=False)
        stores_pw = idx.has(r"password", include_configs=False)
        for f, ln, _ in weak[:3]:
            res.find("password_storage", "Password hashed with a fast hash", Severity.high,
                     "MD5/SHA hashes of passwords can be brute-forced quickly after a database leak.",
                     "Use argon2id, scrypt or bcrypt with per-user salts.", [ctx.ev(f, ln)], confidence=0.85)
        plain = idx.text_search(r"password\s*==\s*\w+\.password|\.password\s*==\s*(request|data|body|form)", include_configs=False, limit=5)
        for f, ln, _ in plain[:2]:
            res.find("password_storage", "Plain-text password comparison", Severity.critical,
                     "Passwords appear to be stored and compared in plain text.", "Store only slow salted hashes and compare with a constant-time verify.",
                     [ctx.ev(f, ln)], confidence=0.7)
        res.assess("password_storage", (90 if strong and not weak and not plain else 30 if weak or plain else 60) if stores_pw else None,
                   "Strong password hashing." if strong else ("Weak hashing found." if weak else "No password hashing library found."))

        # ---- sensitive logging -------------------------------------------
        sens = []
        for path, tree in idx.py_ast.items():
            if idx.files[path].non_production:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and re.search(r"(logger|logging|log)\.(debug|info|warning|error|exception|critical)$|^print$", call_name(node)):
                    names = [n.id for n in ast.walk(node) if isinstance(n, ast.Name)] + [n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)]
                    hit = [n for n in names if SENSITIVE.search(n) and not re.search(r"(?i)(tokens?_(count|usage|limit)|max_tokens|tokenizer|token_count|input_tokens|output_tokens)", n)]
                    if hit:
                        sens.append((path, node.lineno, hit[0]))
        for path, ln, nm in sens[:4]:
            res.find("sensitive_logging", f"Sensitive value `{nm}` written to logs", Severity.medium,
                     "Logs are widely accessible and retained; secrets or personal data in them leak.",
                     "Redact sensitive fields before logging.", [ctx.ev(path, ln)], confidence=0.6)
        res.assess("sensitive_logging", max(20, 92 - 15 * len(sens)), f"{len(sens)} log statements include sensitive-looking values.")

        # ---- insecure configuration -------------------------------------
        checks = [
            (r"DEBUG\s*=\s*True|debug\s*=\s*True\)|app\.run\(.*debug\s*=\s*True", "Debug mode enabled", Severity.medium,
             "Debug mode exposes stack traces and sometimes an interactive console.", "Disable debug outside development, driven by configuration."),
            (r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|origin:\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*", "CORS allows any origin", Severity.medium,
             "Any website can call the API from a user's browser.", "Restrict allowed origins to known front-ends."),
            (r"verify\s*=\s*False|rejectUnauthorized:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", "TLS certificate verification disabled", Severity.high,
             "Disabling verification allows man-in-the-middle attacks.", "Keep verification on; configure a CA bundle if needed."),
            (r"jwt\.decode\([^)]*(verify\s*=\s*False|options\s*=\s*\{[^}]*verify_signature['\"]?\s*:\s*False)|algorithms\s*=\s*\[\s*['\"]none['\"]", "JWT signature verification disabled", Severity.critical,
             "Tokens are accepted without checking their signature, so anyone can forge one.", "Always verify signatures with a pinned algorithm list."),
            (r"pickle\.loads?\(|yaml\.load\((?![^)]*Loader=yaml\.SafeLoader)|marshal\.loads", "Unsafe deserialization", Severity.high,
             "Deserialising untrusted data with pickle/yaml.load can execute code.", "Use json or yaml.safe_load for untrusted input."),
        ]
        cfg_hits = 0
        for rx, title, sev, desc, rec in checks:
            for f, ln, _ in idx.text_search(rx, include_configs=True, limit=4):
                if (idx.files.get(f) and idx.files[f].non_production) or re.search(r"(example|sample|test)", f, re.I):
                    continue
                cfg_hits += 1
                res.find("insecure_config", title, sev, desc, rec, [ctx.ev(f, ln)], source="tool:pattern", confidence=0.85)
        n_cfg = cfg_hits + bandit_by_param.get("insecure_config", 0)
        res.assess("insecure_config", max(10, 95 - 15 * n_cfg), f"{n_cfg} insecure configuration patterns.")

        # ---- prompt injection --------------------------------------------
        if "genai" in ctx.traits:
            spots = ctx.facts.get("user_input_in_prompt") or []
            tools_with_side_effects = idx.has(r"(tool|function).*(delete|write|send|execute|shell|subprocess|sql)", include_configs=False)
            for f, ln in spots[:3]:
                res.find("prompt_injection", "Request data interpolated directly into a prompt", Severity.medium if not tools_with_side_effects else Severity.high,
                         "User-controlled text becomes part of the instructions sent to the model; it can override them"
                         + (", and the model has tools with side effects." if tools_with_side_effects else "."),
                         "Keep instructions in the system prompt, pass user text as clearly delimited data, and gate tool calls "
                         "behind allow-lists and human approval for destructive actions.", [ctx.ev(f, ln)], confidence=0.65)
            res.assess("prompt_injection", max(20, 85 - 15 * len(spots) - (15 if tools_with_side_effects and spots else 0)),
                       f"{len(spots)} prompts embed request data directly; side-effecting tools {'present' if tools_with_side_effects else 'not found'}.")

        # ---- container security ------------------------------------------
        dockerfiles = {p: t for p, t in idx.configs.items() if p.rsplit("/", 1)[-1].startswith("Dockerfile")}
        if dockerfiles:
            problems = 0
            for p, text in dockerfiles.items():
                lines = text.splitlines()
                if not re.search(r"^\s*USER\s+(?!root\b)\S+", text, re.M | re.I):
                    problems += 1
                    res.find("container_security", "Container runs as root", Severity.medium,
                             "No non-root USER is set, so a compromise of the app is root inside the container.",
                             "Create an unprivileged user and switch to it with USER.", [ctx.ev(p, 1)], confidence=0.95)
                stages: set[str] = set()
                for i, line in enumerate(lines, 1):
                    m = re.match(r"\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
                    image = m.group(1) if m else ""
                    if m and m.group(2):
                        stages.add(m.group(2).lower())
                    tag = image.rsplit("/", 1)[-1]
                    if m and image.lower() not in stages and image != "scratch" and "$" not in image and \
                            ("@" not in image and (":" not in tag or tag.endswith(":latest"))):
                        problems += 1
                        res.find("container_security", "Unpinned base image", Severity.low,
                                 "Untagged or :latest base images change underneath you and break reproducibility.",
                                 "Pin a specific version tag, ideally by digest.", [ctx.ev(p, i)], confidence=0.9)
                    if re.match(r"\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|API_KEY)\w*\s*=?\s*\S+", line, re.I):
                        problems += 1
                        res.find("container_security", "Secret baked into image", Severity.high,
                                 "ENV/ARG values are stored in image layers and visible with docker history.",
                                 "Inject secrets at runtime (env, secret mounts).", [ctx.ev(p, i)], confidence=0.8)
            res.assess("container_security", max(15, 95 - 15 * problems), f"{len(dockerfiles)} Dockerfiles, {problems} hardening issues.")
        res.facts["tools"] = tools_used

    # ---- tool wrappers ----------------------------------------------------
    def _gitleaks(self, ctx: AuditContext) -> list[tuple[str, int, str, str]]:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "gl.json"
            mode = ["git"] if ctx.repo.has_history else ["dir"]
            proc = _run([tool("gitleaks") or "gitleaks", *mode, str(ctx.repo.path), "--report-format", "json", "--report-path", str(report),
                         "--no-banner", "--exit-code", "0", "--redact"], timeout=240)
            if proc is None or not report.exists():
                proc = _run([tool("gitleaks") or "gitleaks", "detect", "--source", str(ctx.repo.path), "--report-format", "json",
                             "--report-path", str(report), "--no-banner", "--exit-code", "0", "--redact"], timeout=240)
            if not report.exists():
                return []
            try:
                data = json.loads(report.read_text() or "[]")
            except ValueError:
                return []
        out = []
        for item in data:
            f = item.get("File", "")
            if f.startswith(str(ctx.repo.path)):
                f = str(Path(f).relative_to(ctx.repo.path))
            if f in ctx.idx.files or f in ctx.idx.configs:
                out.append((f, int(item.get("StartLine", 1)), item.get("Description") or item.get("RuleID", "secret"), "tool:gitleaks"))
        return out

    def _bandit(self, ctx: AuditContext) -> list[dict]:
        proc = _run([tool("bandit") or "bandit", "-r", str(ctx.repo.path), "-f", "json", "-q",
                     "-x", ",".join(str(ctx.repo.path / d) for d in ("tests", "test", ".venv", "venv", "node_modules"))], timeout=300)
        if proc is None or not proc.stdout.strip():
            return []
        try:
            results = json.loads(proc.stdout).get("results", [])
        except ValueError:
            return []
        for r in results:
            r["filename"] = str(Path(r["filename"]).resolve().relative_to(ctx.repo.path.resolve()))
        return results
