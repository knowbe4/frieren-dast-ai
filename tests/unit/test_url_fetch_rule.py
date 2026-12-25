"""The source rule for fetches of a URL the application does not control.

Every vulnerable snippet has a checked twin: the rule must report the first and stay
silent on the second, so detection and false positives are measured together.
"""

from __future__ import annotations

import textwrap

import pytest

from dast.code_analysis.pattern_scanner import scan_patterns
from dast.code_analysis.url_fetch_rule import (
    BACKEND_SELECTOR,
    EXTERNAL_RESPONSE,
    REQUEST,
    find_untrusted_fetches,
)


def _leads(language: str, source: str):
    return find_untrusted_fetches(textwrap.dedent(source), language)


# A portal that asks a key server, named by the caller, where the package is.
CSHARP_KEY_SERVER = """
    public async Task<Stream> OpenPackage(string packageId, string keyServerHost)
    {
        var keyServer = new KeyServerClient("https://" + keyServerHost + "/soap");
        var location = await keyServer.GetDownloadLocationAsync(packageId);
        var request = WebRequest.Create(location.DownloadUrl);
        return (await request.GetResponseAsync()).GetResponseStream();
    }
"""

VULNERABLE = [
    ("csharp", CSHARP_KEY_SERVER, EXTERNAL_RESPONSE),
    ("csharp", """
        private async Task<byte[]> Load(GetDownloadLocationResponse response)
        {
            return await _http.GetByteArrayAsync(response.DownloadUrl);
        }
    """, EXTERNAL_RESPONSE),
    ("java", """
        public InputStream open(String id) throws IOException {
            PackageInfo info = restTemplate.getForObject(directoryUrl + id, PackageInfo.class);
            URL target = new URL(info.getDownloadUrl());
            return target.openStream();
        }
    """, EXTERNAL_RESPONSE),
    ("python", """
        def fetch_package(package_id):
            answer = requests.get(f"{settings.DIRECTORY}/packages/{package_id}").json()
            download_url = answer["download_url"]
            return requests.get(download_url).content
    """, EXTERNAL_RESPONSE),
    ("python", """
        def reader(request, address):
            guid, _, server = request.path_params["address"].partition("@")
            return requests.get(f"https://{server}/package/{guid}")
    """, BACKEND_SELECTOR),
    ("javascript", """
        async function load(id) {
          const answer = await fetch(`${process.env.DIRECTORY}/items/${id}`);
          const { downloadUrl } = await answer.json();
          return fetch(downloadUrl);
        }
    """, EXTERNAL_RESPONSE),
    ("javascript", """
        async function status(req, res) {
          const server = req.query.server;
          const answer = await axios.get(`https://${server}/status`);
          res.json(answer.data);
        }
    """, BACKEND_SELECTOR),
    ("ruby", """
        def download
          info = JSON.parse(directory_response.body)
          URI.open(info["download_url"]).read
        end
    """, EXTERNAL_RESPONSE),
    ("php", """
        function load($id) {
            $info = json_decode($this->directory->find($id));
            return file_get_contents($info->downloadUrl);
        }
    """, EXTERNAL_RESPONSE),
    ("go", """
        func load(w http.ResponseWriter, r *http.Request) {
            target := r.URL.Query().Get("target")
            answer, err := http.Get(target)
        }
    """, REQUEST),
]


@pytest.mark.parametrize("language,source,kind", VULNERABLE,
                         ids=[f"{lang}-{kind}-{n}" for n, (lang, _, kind) in enumerate(VULNERABLE)])
def test_unchecked_fetch_is_reported_with_its_source(language, source, kind):
    leads = _leads(language, source)
    assert [lead.source_kind for lead in leads] == [kind]
    assert leads[0].missing == ("scheme", "host")
    assert leads[0].severity == "high"
    assert "file://" in leads[0].detail and "169.254" in leads[0].detail


CHECKED = [
    ("csharp", """
        public async Task<Stream> OpenPackage(string packageId)
        {
            var location = await _keyServer.GetDownloadLocationAsync(packageId);
            var target = new Uri(location.DownloadUrl);
            if (target.Scheme != Uri.UriSchemeHttps || !AllowedHosts.Contains(target.Host))
                throw new SecurityException();
            return await _http.GetStreamAsync(target);
        }
    """),
    ("python", """
        def fetch_package(package_id):
            answer = requests.get(f"{settings.DIRECTORY}/packages/{package_id}").json()
            target = urlparse(answer["download_url"])
            if target.scheme != "https" or target.hostname not in ALLOWED_HOSTS:
                raise ValueError("refused")
            return requests.get(answer["download_url"]).content
    """),
    ("python", """
        def fetch_package(package_id):
            url = directory_client.locate(package_id)["download_url"]
            validate_outbound_url(url)
            return requests.get(url).content
    """),
    ("javascript", """
        async function load(id) {
          const { downloadUrl } = await (await fetch(`${process.env.DIRECTORY}/items/${id}`)).json();
          const target = new URL(downloadUrl);
          if (target.protocol !== 'https:' || !allowedHosts.has(target.hostname)) throw new Error('refused');
          return fetch(target);
        }
    """),
]


@pytest.mark.parametrize("language,source", CHECKED, ids=[f"{lang}-{n}" for n, (lang, _) in enumerate(CHECKED)])
def test_scheme_and_host_checks_silence_the_rule(language, source):
    assert _leads(language, source) == []


TRUSTED = [
    ("python", 'def ping():\n    return requests.get("https://api.example.com/health")\n'),
    ("python", 'def item(request):\n    return requests.get("https://api.example.com/items/" + request.args["id"])\n'),
    ("python", "def ping():\n    return requests.get(settings.directory_url)\n"),
    ("python", 'def ping():\n    base = os.environ["DIRECTORY"]\n    return requests.get(f"{base}/health")\n'),
    ("javascript", "async function ping() {\n  return fetch(`${process.env.DIRECTORY}/health`);\n}\n"),
    ("csharp", 'public Task<string> Ping()\n{\n    var url = Configuration["Directory:Url"];\n'
               "    return _http.GetStringAsync(url);\n}\n"),
    # Only the path comes from outside; the server is the application's choice.
    ("python", 'def item(request, base):\n    key = request.args["id"]\n'
               '    return requests.get(f"{base}/items/{key}")\n'),
    ("javascript", "async function item(req) {\n  const key = req.query.id;\n"
                   "  return fetch(baseUrl + '/items/' + key);\n}\n"),
    # A value whose origin is not visible is not a lead.
    ("python", "def get(url):\n    return requests.get(url)\n"),
    ("python", "# requests.get(request.args['url'])\n"),
]


@pytest.mark.parametrize("language,source", TRUSTED, ids=[f"{lang}-{n}" for n, (lang, _) in enumerate(TRUSTED)])
def test_literals_configuration_and_unknown_origins_are_not_reported(language, source):
    assert _leads(language, source) == []


def test_a_scheme_check_alone_is_reported_as_the_missing_host_check():
    (lead,) = _leads("python", """
        def fetch_package(package_id):
            url = directory_client.locate(package_id)["download_url"]
            if not url.startswith("https://"):
                raise ValueError("refused")
            return requests.get(url).content
    """)
    assert lead.missing == ("host",)
    assert lead.severity == "medium"
    assert "file://" not in lead.detail


def test_a_check_in_another_function_does_not_count():
    leads = _leads("python", """
        def other(url):
            if urlparse(url).scheme != "https" or urlparse(url).hostname not in ALLOWED_HOSTS:
                raise ValueError

        def fetch_package(package_id):
            url = directory_client.locate(package_id)["download_url"]
            return requests.get(url).content
    """)
    assert len(leads) == 1


def test_scan_patterns_reports_the_lead_with_file_line_and_reason():
    matches = scan_patterns([{"path": "Portal/Reader.cs", "language": "csharp",
                              "content": textwrap.dedent(CSHARP_KEY_SERVER)}])
    (match,) = [m for m in matches if m.cwe == "CWE-918"]
    assert (match.file_path, match.pattern_id, match.severity) == ("Portal/Reader.cs", "URL001", "high")
    assert "WebRequest.Create" in match.line_content
    assert "line 5" in match.detail


def test_a_line_another_ssrf_pattern_reported_is_not_reported_twice():
    matches = scan_patterns([{"path": "a.rb", "language": "ruby",
                              "content": "def show\n  URI.open(params[:url])\nend\n"}])
    assert len([m for m in matches if m.cwe == "CWE-918"]) == 1


def test_the_hypothesis_prompt_gets_the_reason_and_the_most_severe_matches_first(monkeypatch):
    import asyncio

    from dast.ai import bedrock_client
    from dast.code_analysis import analyzer
    from dast.code_analysis.pattern_scanner import PatternMatch

    noise = [PatternMatch("a.js", n, "el.innerHTML = x", "JS002", "DOM XSS", "medium", "CWE-79", "javascript")
             for n in range(40)]
    lead = scan_patterns([{"path": "Reader.cs", "language": "csharp",
                           "content": textwrap.dedent(CSHARP_KEY_SERVER)}])
    prompts = []
    monkeypatch.setattr(bedrock_client, "invoke", lambda **kw: prompts.append(kw["user"]) or "")

    async def go():
        await analyzer._generate_hypotheses([], noise + lead, asyncio.get_running_loop())

    asyncio.run(go())
    assert "Reader.cs" in prompts[0] and "external_response" in prompts[0]
