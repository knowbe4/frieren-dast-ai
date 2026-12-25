"""
Source rule: a server-side fetcher whose URL is not under the application's control.

The line-by-line patterns in ``pattern_scanner`` only see ``open(params[...])``. The
costly variant of SSRF spans several lines and never touches a request parameter at
the sink: the application asks another service for a document, that service answers
with a ``DownloadUrl``, and the application fetches it. Whoever controls that service
(or the request value that names it) chooses the URL, ``file://`` included.

For every fetch call this rule walks the URL expression back through the assignments
of the enclosing function and classifies where the value comes from:

  - ``external_response``  a field of another service's answer
  - ``backend_selector``   a host the caller named (``guid@host``, a ``server`` parameter)
  - ``request``            a request parameter used directly

A fetch is reported unless the function checks BOTH the scheme and the host. Values
that come from literals, configuration or the environment are never reported, and
neither is a value whose origin the rule cannot see: a lead must name its source.

Heuristic on purpose: no parser, no LLM, works on a partial checkout.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

# How far back a function can start, and how many assignments a value is followed through.
_MAX_SCOPE_LINES = 120
_MAX_HOPS = 5
_MAX_ARGUMENT_CHARS = 400
_MAX_LINE_CHARS = 2000

EXTERNAL_RESPONSE = "external_response"
BACKEND_SELECTOR = "backend_selector"
REQUEST = "request"


@dataclass
class FetchLead:
    """One fetch call whose URL the application does not control."""

    line_number: int
    source_kind: str
    source_line: int
    missing: Tuple[str, ...]    # ("scheme", "host"), or the one that is absent

    @property
    def title(self) -> str:
        origin = {
            EXTERNAL_RESPONSE: "a URL taken from another service's response",
            BACKEND_SELECTOR: "a backend host chosen by the caller",
            REQUEST: "a URL taken from the request",
        }[self.source_kind]
        return f"SSRF: server fetches {origin} without a {' and '.join(self.missing)} allow-list"

    @property
    def severity(self) -> str:
        return "high" if len(self.missing) == 2 else "medium"

    @property
    def detail(self) -> str:
        consequence = {
            ("scheme", "host"): "file:// and internal hosts (loopback, 169.254.0.0/16, RFC1918) are reachable",
            ("scheme",): "file:// and other non-HTTP schemes are accepted",
            ("host",): "internal hosts (loopback, 169.254.0.0/16, RFC1918) are reachable",
        }[self.missing]
        return (f"The URL originates at line {self.source_line} ({self.source_kind}); "
                f"no {' or '.join(self.missing)} check was found before the fetch, so {consequence} "
                f"to whoever controls that value.")


# ── fetch calls ────────────────────────────────────────────────────────────
# Each regex ends right after the opening parenthesis; the URL is the first argument
# unless the call takes the HTTP method first.

_SINKS: Dict[str, Tuple[re.Pattern, ...]] = {
    "csharp": (
        re.compile(r"\bWebRequest\.Create(?:Http)?\s*\("),
        re.compile(r"\.(?:GetAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|PostAsync|PutAsync)\s*\("),
        re.compile(r"\.(?:DownloadFile|DownloadData|DownloadString|OpenRead)(?:TaskAsync|Async)?\s*\("),
        re.compile(r"\bnew\s+(?:HttpRequestMessage|CloudBlockBlob|BlobClient|BlockBlobClient|RestClient)\s*\("),
    ),
    "java": (
        re.compile(r"\bnew\s+(?:URL|HttpGet|HttpPost|UrlResource)\s*\("),
        re.compile(r"\bURI\.create\s*\("),
        re.compile(r"\.(?:getForObject|getForEntity|postForObject|postForEntity)\s*\("),
    ),
    "python": (
        re.compile(r"\b(?:requests|httpx|session|client|http)\.(?:get|post|put|head|request|stream)\s*\("),
        re.compile(r"\burlopen\s*\("),
        re.compile(r"\burlretrieve\s*\("),
    ),
    "javascript": (
        re.compile(r"(?<![\w.])fetch\s*\("),
        re.compile(r"\b(?:axios|got|superagent|needle)(?:\.(?:get|post|put|head|request|stream))?\s*\("),
        re.compile(r"\bhttps?\.(?:get|request)\s*\("),
    ),
    "ruby": (
        re.compile(r"\bURI\.open\s*\("),
        re.compile(r"\bNet::HTTP\.(?:get|get_response|post)\s*\("),
        re.compile(r"\b(?:HTTParty|Faraday|RestClient)\.(?:get|post|head)\s*\("),
    ),
    "php": (
        re.compile(r"\bfile_get_contents\s*\("),
        re.compile(r"\bcurl_init\s*\("),
        re.compile(r"\bcurl_setopt\s*\(\s*\$\w+\s*,\s*CURLOPT_URL\s*,"),
    ),
    "go": (
        re.compile(r"\bhttp\.(?:Get|Head|Post|NewRequest|NewRequestWithContext)\s*\("),
        re.compile(r"\b\w*[cC]lient\.(?:Get|Head|Post)\s*\("),
    ),
}

_METHOD_ARGUMENT_RE = re.compile(
    r"^(?:HttpMethod\.\w+|http\.Method\w+|[\"'](?:GET|POST|PUT|HEAD|PATCH|DELETE)[\"']|\w*[cC]te?xt?)$")

# ── where a value comes from ───────────────────────────────────────────────

_REQUEST_RE = re.compile(
    r"\bRequest\.(?:Query|Form|Path|RouteValues|Params|QueryString|Headers|Body)|\bRequest\s*\[|"
    r"\brequest\.(?:args|form|json|values|GET|POST|query_params|path_params|params|headers|getParameter|getHeader|body|query)\b|"
    r"\breq\.(?:query|body|params|headers|FormValue|URL)\b|\br\.(?:URL|FormValue|PostFormValue)\b|"
    r"(?<![\w.])params\s*\[|\$_(?:GET|POST|REQUEST|COOKIE)\b|\$request->|\bc\.(?:Query|Param)\(|\bctx\.(?:query|params|request)\b")

# A URL-shaped field: DownloadUrl, download_url, blobUri, ["location"], getDownloadUrl().
_URL_FIELD = (r"(?:\w*(?:[uU][rR][lLiI]|[lL]ocation|[eE]ndpoint|[hH]ref)\w*)")
_URL_MEMBER_RE = re.compile(
    rf"(?P<object>[A-Za-z_$][\w$]*)(?:\(\))?(?:\?|!)?(?:\.|->|\?\.)(?P<field>{_URL_FIELD})\b"
    rf"|(?P<object2>[A-Za-z_$][\w$]*)(?:\.get)?[\[(]\s*[:\"'](?P<field2>{_URL_FIELD})[\"']?\s*[\])]")

# Another service was called and its answer parsed.
_RESPONSE_RE = re.compile(
    r"\bJsonConvert\.DeserializeObject|\bJsonSerializer\.Deserialize|\bReadFromJsonAsync|\bReadAsAsync|"
    r"\bGetFromJsonAsync|\bReadAsStringAsync|\bXDocument\.(?:Parse|Load)|\bXmlSerializer|\bXElement\.Parse|"
    r"\bGetResponse(?:Async|Stream)?\s*\(|\.json\s*\(\s*\)|\bjson\.loads?\s*\(|\bJSON\.parse\s*\(|"
    r"\bjson_decode\s*\(|\bjson\.(?:Unmarshal|NewDecoder)|\breadValue\s*\(|\bfromstring\s*\(|"
    r"\b(?:getForObject|getForEntity|postForObject|postForEntity)\s*\(")

# ``keyServerClient.GetDownloadLocation(...)``: a call on a generated or typed client.
_CLIENT_CALL_RE = re.compile(
    r"\b(?!(?i:http|web|rest)_?[cC]lient\b)\w*(?:[cC]lient|[sS]ervice|[sS]erver|[pP]roxy|[gG]ateway|[sS]tub|[cC]hannel|[aA]pi)"
    r"(?:\(\))?\s*(?:\.|->|\?\.)\s*[A-Za-z_]\w*\s*\(")

# The caller names the host: "guid@host", a server/host/endpoint value cut from input.
_SPLIT_AT_RE = re.compile(r"[sS]plit\s*\(\s*(?:new\s*\[\s*\]\s*\{\s*)?[\"']@[\"']|[pP]artition\s*\(\s*[\"']@[\"']|"
                          r"(?:indexOf|IndexOf|LastIndexOf|strrpos|strpos|explode)\s*\([^)]*[\"']@[\"']")
_HOST_NAME_RE = re.compile(r"(?:server|host|hostname|domain|endpoint|base_?url|upstream|backend|gateway|authority)s?$",
                           re.IGNORECASE)

_TRUSTED_OBJECT_RE = re.compile(
    r"^(?:_?config(?:uration)?|_?settings?|_?options?|_?opts|env|environ|process|os|constants?|consts?|"
    r"app_?settings|props?|properties|this|self|window|document|navigator)$", re.IGNORECASE)
_TRUSTED_VALUE_RE = re.compile(
    r"\bConfiguration\s*\[|\bConfigurationManager\b|\bGetEnvironmentVariable|\bprocess\.env\b|\bos\.(?:environ|getenv|Getenv)\b|"
    r"\bENV\s*[\[.]|\bgetenv\s*\(|\bRails\.(?:configuration|application)|\bSystem\.getenv")

# ── checks ─────────────────────────────────────────────────────────────────

_SCHEME_CHECK_RE = re.compile(
    r"\.Scheme\b\s*(?:==|!=|\.Equals|is\b)|\bUriScheme(?:Https?)\b|\.scheme\b\s*(?:==|!=|in\b|not\b|\.equals)|"
    r"\.getScheme\s*\(|\.protocol\b\s*(?:===?|!==?)|\.Scheme\s*[!=]=|"
    r"\b(?:startsWith|StartsWith|startswith|start_with\?|starts_with|HasPrefix)\s*\([^)\n]*[\"']https?:|"
    r"\bPHP_URL_SCHEME\b|\ballowed_?(?:schemes?|protocols?)\b|\bCURLOPT_PROTOCOLS(?:_STR)?\b|"
    r"\bis_a\?\s*\(?\s*URI::HTTP|\bURI::HTTPS?\b\s*===", re.IGNORECASE)
_HOST_CHECK_RE = re.compile(
    r"\b(?:allow(?:ed)?|trusted|permitted|white_?list(?:ed)?|allow_?list(?:ed)?)_?(?:host|domain|origin|server|url)s?\w*|"
    r"\b(?:host|domain|server|url)s?_?(?:allow_?list|white_?list)\w*|\bIsLoopback\b|\bis_(?:private|loopback|link_local|global)\b|"
    r"\bisLoopbackAddress\b|\bisSiteLocalAddress\b|\bisLinkLocalAddress\b|\bIsPrivate\b|\bprivate\?|\bloopback\?|"
    r"(?:\.Host|\.hostname|\.host|\.getHost\s*\(\s*\)|\.Hostname\s*\(\s*\))\s*(?:===?|!==?|\.Equals|\.equals|\.EndsWith|\.endsWith|\.endswith|in\b|not\s+in\b)|"
    r"\.(?:includes|Contains|contains|has|include\?)\s*\(\s*\w+\.(?:Host|hostname|host|Hostname)\b", re.IGNORECASE)
# A helper that names the whole job; its body may live in another file.
_FULL_CHECK_RE = re.compile(
    r"\b(?:assert|ensure|validate|verify|check|is|require)_?(?:safe|allowed|trusted|public|external|valid)?_?"
    r"(?:outbound|remote|download|fetch|external|target)?_?(?:ur[li]|destination)(?:_?(?:safe|allowed|trusted))?\s*\(|"
    r"\bssrf\w*\s*[.(]|\bsafe_?(?:fetch|request|get|url)\w*\s*\(", re.IGNORECASE)

_COMMENT_RE = re.compile(r"^\s*(?://|#(?!\{)|\*|/\*|--)")
_SCOPE_START: Dict[str, re.Pattern] = {
    "python": re.compile(r"^\s*(?:async\s+)?def\s+\w+"),
    "ruby": re.compile(r"^\s*def\s+\w+"),
    "go": re.compile(r"^\s*func\b"),
    "php": re.compile(r"\bfunction\b[^;]*$"),
    "javascript": re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|=>\s*\{\s*$|"
                             r"^\s*(?:async\s+)?(?!if\b|for\b|while\b|switch\b|catch\b|return\b)\w+\s*\([^)]*\)\s*\{\s*$"),
    "csharp": re.compile(r"^\s*(?:\[[^\]]+\]\s*)?(?:public|private|protected|internal|static|async)\b[^;=]*\([^;]*$"),
    "java": re.compile(r"^\s*(?:public|private|protected|static)\b[^;=]*\([^;]*$"),
}
_IDENTIFIER_RE = re.compile(r"\$?[A-Za-z_]\w*")
_STRING_RE = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'")
# ``$"https://{host}/x"``, ``f"{base}/x"``, "`${url}`", "#{url}": the braces hold code.
_INTERPOLATION_RE = re.compile(r"[#$]?\{\s*([^{}\"']+?)\s*\}")


def _code_only(expression: str) -> str:
    """``expression`` with string literals reduced to the code they interpolate."""
    def keep_interpolated(match: re.Match) -> str:
        return " " + " ".join(_INTERPOLATION_RE.findall(match.group(0))) + " "
    return _STRING_RE.sub(keep_interpolated, expression).replace("`", " ")


def _authority_part(expression: str) -> str:
    """The part of a URL built from pieces that decides its scheme and host.

    ``f"{base}/items/{id}"`` and ``base + "/items/" + id`` can only reach the server
    in ``base``, wherever ``id`` comes from, so what follows the first slash of the
    path is dropped. Any other expression is returned whole."""
    literal = re.match(r"\s*[$@fFrRbB]{0,2}([\"'`])", expression)
    concatenated = re.match(r"\s*\$?[A-Za-z_][\w.$>-]*\s*(?:\+|\.(?=\s*[\"']))\s*([\"'])", expression)
    if literal is None and concatenated is None:
        return expression
    begin = (literal or concatenated).end()
    scheme = re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", expression[begin:])
    if scheme:
        begin += scheme.end()
    depth = 0
    for position in range(begin, len(expression)):
        char = expression[position]
        if char == "{":
            depth += 1
        elif char == "}":
            depth = max(0, depth - 1)
        elif char == "/" and depth == 0:
            quote = (literal or concatenated).group(1)
            return expression[:position] + (quote if expression[:position].count(quote) % 2 else "")
    return expression


def _first_argument(text: str) -> str:
    """The first argument of a call; ``text`` starts right after the parenthesis."""
    depth, quote, start = 0, "", 0
    arguments: List[str] = []
    for position, char in enumerate(text[:_MAX_ARGUMENT_CHARS]):
        if quote:
            if char == quote and text[position - 1] != "\\":
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                arguments.append(text[start:position])
                break
            depth -= 1
        elif char == "," and depth == 0:
            arguments.append(text[start:position])
            start = position + 1
            if len(arguments) == 3:
                break
    else:
        arguments.append(text[start:_MAX_ARGUMENT_CHARS])
    arguments = [argument.strip() for argument in arguments]
    while len(arguments) > 1 and _METHOD_ARGUMENT_RE.match(arguments[0]):
        arguments.pop(0)
    return arguments[0] if arguments else ""


def _scope_start(lines: List[str], sink: int, language: str) -> int:
    """Index of the line where the function holding ``sink`` starts."""
    pattern = _SCOPE_START.get(language)
    floor = max(0, sink - _MAX_SCOPE_LINES)
    if pattern is not None:
        for index in range(sink, floor - 1, -1):
            if pattern.search(lines[index]):
                return index
    return floor


def _assignment(lines: List[str], name: str, before: int, start: int) -> Optional[Tuple[int, str]]:
    """The closest assignment to ``name`` above line ``before``: (line index, value)."""
    bare = re.escape(name.lstrip("$"))
    pattern = re.compile(
        rf"(?:^|[\s(,;{{])\$?{bare}\b(?:\s*:\s*[\w<>\[\]?.| ]+?)?(?:\s*,\s*\$?\w+)*\s*(?::=|=(?![=>~]))\s*(?P<value>.+)$")
    unpacked = re.compile(rf"(?:\{{[^}}=]*\b{bare}\b[^}}=]*\}}|[\w$]+(?:\s*,\s*[\w$]+)*\s*,\s*\$?{bare}\b[\w\s,$]*)"
                          rf"\s*(?::=|=(?![=>~]))\s*(?P<value>.+)$")
    for index in range(before - 1, start - 1, -1):
        line = lines[index]
        if _COMMENT_RE.match(line):
            continue
        match = pattern.search(line) or unpacked.search(line)
        if match is None:
            continue
        value = match.group("value")
        # A call broken over several lines is one value.
        following = index + 1
        while value.count("(") > value.count(")") and following < min(len(lines), index + 6):
            value += " " + lines[following].strip()
            following += 1
        return index, value[:_MAX_ARGUMENT_CHARS]
    return None


def _direct_source(expression: str) -> Optional[str]:
    """What ``expression`` itself reveals about its origin, without following names."""
    if _SPLIT_AT_RE.search(expression):
        return BACKEND_SELECTOR
    if _REQUEST_RE.search(expression):
        return REQUEST
    if _RESPONSE_RE.search(expression) or _CLIENT_CALL_RE.search(expression):
        return EXTERNAL_RESPONSE
    return None


def _trace(expression: str, line: int, lines: List[str], start: int) -> Optional[Tuple[str, int]]:
    """Follow ``expression`` back to its origin: (source kind, line index) or None."""
    pending: List[Tuple[str, int, int]] = [(expression, line, 0)]
    seen: Set[Tuple[str, int]] = set()
    while pending:
        current, at, hops = pending.pop(0)
        current = _authority_part(current)
        if _TRUSTED_VALUE_RE.search(current):
            continue
        source = _direct_source(current)
        if source is not None:
            return source, at
        if hops >= _MAX_HOPS:
            continue
        for name in _IDENTIFIER_RE.findall(_code_only(current)):
            if (name, at) in seen or _TRUSTED_OBJECT_RE.match(name.lstrip("$")):
                continue
            seen.add((name, at))
            found = _assignment(lines, name, at, start)
            if found is not None:
                pending.append((found[1], found[0], hops + 1))
    return None


def _is_host_selector(expression: str, lines: List[str], line: int, start: int) -> bool:
    """The request value decides the HOST of the URL, not just a part of its path."""
    host = re.search(r"https?://[\"'`]?\s*(?:\+|\.|\$?\{|#\{|%s|\{\}|\{0\})\s*[\"'`]?\s*\$?([A-Za-z_]\w*)?", expression)
    if host is None:
        for name in _IDENTIFIER_RE.findall(_code_only(expression)):
            found = _assignment(lines, name, line, start)
            if found is not None and re.search(r"https?://[\"'`]?\s*(?:\+|\.|\$?\{|#\{|%s|\{\}|\{0\})", found[1]):
                return True
        return False
    return host.group(1) is None or bool(_HOST_NAME_RE.search(host.group(1)))


def _path_only(expression: str) -> bool:
    """``"https://api.example.com/items/" + id``: the scheme and the host are fixed."""
    return bool(re.match(r"\s*(?:new\s+\w+\s*\(\s*)?[$f@]*[\"'`]https?://[\w.-]+(?::\d+)?[/?]", expression))


def _parameter_member(expression: str, lines: List[str], start: int, sink: int) -> Optional[int]:
    """``package.DownloadUrl`` where ``package`` was handed to the function: the object is a
    parsed answer whose origin is elsewhere, and the field name says it holds a URL."""
    for match in _URL_MEMBER_RE.finditer(expression):
        name = match.group("object") or match.group("object2") or ""
        if _TRUSTED_OBJECT_RE.match(name.lstrip("$")) or name[:1].isupper() and "$" not in name:
            continue
        signature = " ".join(lines[start:min(sink, start + 6)])
        typed = re.search(rf"\b(\w*(?:Response|Result|Reply|Answer|Dto|DTO))(?:<[^>]*>)?\s+{re.escape(name)}\b", signature)
        named = re.search(r"(?:response|resp|result|reply|answer)$", name, re.IGNORECASE)
        if typed or (named and re.search(rf"\b{re.escape(name)}\b", signature)):
            return start
    return None


def _missing_checks(lines: List[str], start: int, sink: int) -> Tuple[str, ...]:
    """Which of the two checks the function lacks before (and on) the fetch line."""
    body = "\n".join(line for line in lines[start:sink + 1] if not _COMMENT_RE.match(line))
    if _FULL_CHECK_RE.search(body):
        return ()
    missing = []
    if not _SCHEME_CHECK_RE.search(body):
        missing.append("scheme")
    if not _HOST_CHECK_RE.search(body):
        missing.append("host")
    return tuple(missing)


def find_untrusted_fetches(content: str, language: str) -> List[FetchLead]:
    """Every fetch in ``content`` whose URL comes from outside and is not checked."""
    sinks = _SINKS.get(language)
    if not sinks or not content:
        return []
    lines = [line[:_MAX_LINE_CHARS] for line in content.splitlines()]
    leads: List[FetchLead] = []
    for index, line in enumerate(lines):
        if _COMMENT_RE.match(line):
            continue
        match = next((found for found in (sink.search(line) for sink in sinks) if found), None)
        if match is None:
            continue
        argument = _first_argument(line[match.end():] + " " + " ".join(
            following.strip() for following in lines[index + 1:index + 4]))
        if not argument or _path_only(argument):
            continue
        start = _scope_start(lines, index, language)
        traced = _trace(argument, index, lines, start)
        if traced is None:
            member = _parameter_member(argument, lines, start, index)
            if member is None:
                continue
            traced = (EXTERNAL_RESPONSE, member)
        kind, origin = traced
        if kind == REQUEST and _is_host_selector(argument, lines, index, start):
            kind = BACKEND_SELECTOR
        missing = _missing_checks(lines, start, index)
        if missing:
            leads.append(FetchLead(line_number=index + 1, source_kind=kind,
                                   source_line=origin + 1, missing=missing))
    return leads
