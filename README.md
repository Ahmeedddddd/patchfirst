# PatchFirst API

A public AI API that answers one question: **which package should I update first?**

You send the package file of your project. The API finds the known vulnerabilities, checks which ones attackers
use right now, and gives you an ordered plan with the update command and an explanation in Dutch, French or English.

- **Web page:** https://patchfirst.onrender.com
- **Interactive documentation (Swagger):** https://patchfirst.onrender.com/docs
- **OpenAPI specification:** https://patchfirst.onrender.com/openapi.json

> The free server sleeps when nobody uses it. The first call can take about one minute.

![Live result: the plan for an old Python project, explained by AI](docs/web-page.jpg)

## The problem

An older project quickly has dozens of known vulnerabilities. A normal scanner gives you the full list, and almost
half of it is "high" or "critical". You cannot fix everything today, so where do you start?

The two small examples in this repository show the problem. Measured on 30 December 2026:

| | [Python example](examples/requirements.txt) | [Node.js example](examples/package.json) | Together |
|---|---|---|---|
| Packages in the file | 5 | 4 | 9 |
| Known vulnerabilities | 47 | 76 | **123** |
| "High" or "critical" | 31 | 34 | **65** |
| Used in real attacks (CISA) | 5 | 1 | **6** |

Those 6 are in only 2 packages. PatchFirst puts these two at the top.

## How it works

```mermaid
flowchart TD
    A[requirements.txt, package.json<br/>or package-lock.json] --> B[Read and check the file]
    B --> C[OSV: which vulnerabilities<br/>are in these versions?]
    C --> D[Merge duplicates<br/>GHSA = PYSEC = CVE]
    D --> E[CISA KEV: used in real attacks?<br/>EPSS: chance of an attack]
    E --> F[Fixed rules decide the order]
    F --> G[Find a safe version<br/>and check it again in OSV]
    G --> H[AI explains the plan]
    H --> I{Is every CVE and version<br/>in the text in our data?}
    I -->|yes| J[JSON plan]
    I -->|no| K[Use a fixed text] --> J
```

### Data decides, AI explains

The AI does not search for vulnerabilities and does not choose the order. It only writes the explanation. After
that, the code checks every CVE number and every version in the text. If one is not in the data, the text is thrown
away and replaced by a fixed sentence. The field `ai_texts_rejected` counts how often this happens. Without AI, the
plan still works.

### The order

| Priority | Rule |
|---|---|
| `now` | The vulnerability is in the CISA list of real attacks, or the package itself is malware |
| `this_week` | The chance of an attack (EPSS) is 10% or more, or the severity is critical |
| `plan` | EPSS is 1% or more, or the severity is high or unknown |
| `later` | Everything else |

A package gets the priority of its worst vulnerability. The limits of 10% and 1% are a choice of this project, not
an official standard.

### A safe version

The first version that fixes one problem can have a new problem of its own. So the API checks the new version again
in OSV, up to three rounds. If something is still open, you see it in `still_open`. `major_update` warns you when the
update can break your code.

## The sources

| Source | What it gives |
|---|---|
| [OSV](https://osv.dev) | Known vulnerabilities per package and version |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities that attackers really use, from [the GitHub copy of CISA](https://github.com/cisagov/kev-data) |
| [EPSS](https://www.first.org/epss/) | Chance of an attack in the next 30 days |
| [Groq](https://groq.com), model `openai/gpt-oss-120b` | The explanation, with a strict JSON schema |

If OSV does not answer, you get error 502. The API never says "no vulnerabilities" when it could not check. If CISA
or EPSS does not answer, you still get a plan, and `sources` says what is missing.

## Quick test

```bash
curl -F "file=@requirements.txt" -F "language=en" https://patchfirst.onrender.com/scan/file
```

Or as JSON:

```bash
curl -X POST https://patchfirst.onrender.com/scan \
  -H "Content-Type: application/json" -d @examples/request.json
```

Part of the answer (made without AI, so `explained_by` is `rules`; the full answer is in
[`examples/response.json`](examples/response.json)):

```json
{
  "file_type": "requirements.txt",
  "packages_checked": 5,
  "packages_vulnerable": 4,
  "counts": {
    "now": 1,
    "this_week": 1,
    "plan": 2,
    "later": 0
  },
  "summary": "Bekende lekken in 4 van de 5 packages. Begin met langflow.",
  "actions": [
    {
      "package": "pyyaml",
      "ecosystem": "PyPI",
      "current": "5.1",
      "current_is_exact": true,
      "direct": true,
      "priority": "this_week",
      "update_to": "5.4",
      "still_open": [],
      "major_update": false,
      "command": "pip install \"pyyaml==5.4\"",
      "why": "Een lek is zeer ernstig, of de kans op misbruik is groot.",
      "check": "Draai je tests na de update.",
      "explained_by": "rules",
      "vulnerabilities": [
        {
          "id": "CVE-2020-14343",
          "summary": "Improper Input Validation in PyYAML",
          "severity": "critical",
          "cvss": 9.8,
          "epss": 0.0624,
          "exploited": false,
          "ransomware": false,
          "malicious": false,
          "fixed_in": "5.4",
          "priority": "this_week",
          "url": "https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4"
        }
      ]
    }
  ],
  "skipped": [],
  "complete": true,
  "sources": {
    "osv": "ok",
    "cisa_kev": "ok",
    "epss": "ok",
    "ai": "unavailable",
    "ai_texts_rejected": 0
  }
}
```

## Endpoints

| Method | Path | What it does | AI |
|---|---|---|---|
| `POST` | `/scan` | Makes a plan. JSON with `manifest` and `language` (`nl`, `fr`, `en`) | Yes |
| `POST` | `/scan/file` | The same, with a file upload | Yes |
| `GET` | `/cve/{cve}` | Is this vulnerability used in real attacks? Example: `/cve/CVE-2025-29927` | No |
| `GET` | `/health` | Is the API online? | No |

| Error | Meaning |
|---|---|
| 413 | The file is larger than 1 MB |
| 415 | The upload is not a text file |
| 422 | The file is not readable, has more than 300 packages, or a field is wrong |
| 429 | Too many requests |
| 502 | The vulnerability database does not answer |

## Security

- **Rate limiting:** 5 scans per minute per visitor, and 20 per minute and 200 per day for everyone together.
- **Input validation:** size, file type, number of packages, package names and versions.
- **The AI is limited:** strict JSON schema, no influence on the order, and every fact is checked.
- **The key** is an environment variable on the server and is not in this repository.
- **The web page** never puts text from a file or from the AI in the page as HTML.

**Privacy:** the file is not stored. Package names and versions go to OSV, and CVE numbers go to EPSS. If there is a
vulnerability, those packages also go to Groq (US). Do not send files with secret internal package names.

## Run it yourself

```bash
git clone https://github.com/Ahmeedddddd/patchfirst.git
cd patchfirst
python -m venv .venv
.venv\Scripts\activate        # Mac or Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
copy .env.example .env         # put your Groq key in .env (optional)
uvicorn main:app --reload
```

Open http://127.0.0.1:8000. Run the tests with `pytest`. They use fake sources and a fake AI, so you need no key.

| File | What is in it |
|---|---|
| `main.py` | The endpoints, the scan and the rate limits |
| `parsers.py` | Reads the three file types |
| `sources.py` | Gets the data from OSV, CISA and EPSS |
| `priority.py` | The order, the severity and the safe version |
| `ai.py` | The explanation and the check of that explanation |
| `test_main.py` | The tests |

## Limits

- Only Python (PyPI) and JavaScript (npm).
- A `requirements.txt` or `package.json` shows only the packages you chose yourself. Use a `package-lock.json` to
  check everything.
- For a range such as `^4.17.0`, the API checks the lowest version. Your installed version can be newer.
- "Not in the CISA list" does not mean "never attacked". The list has only attacks that CISA confirmed.
- The code checks CVE numbers and versions in the AI text, but not every sentence. AI can still explain something badly.
