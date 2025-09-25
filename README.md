## phish-link-checker

A tiny Flask web service that accepts an email body or URL, extracts up to 5 URLs/IPs, checks VirusTotal + WHOIS (domain age), applies simple rule-based scoring, and returns JSON with label, score, explanation, and evidence. Optional LLM explanation if `OPENAI_API_KEY` is present.

### Features
- Single endpoint `POST /check` with JSON: `{"text": "<email body or URL>"}`
- Extracts `http/https` URLs, bare domains, and IPv4s, up to 5 each
- VirusTotal v3 lookup for URLs and IPs (with simple in-memory cache)
- WHOIS for domain age/registrar
- Rule-based scoring → label: MALICIOUS / SUSPICIOUS / SAFE
- Optional short LLM explanation if `OPENAI_API_KEY` is set
- Robust to API failures; always returns valid JSON

### Requirements
- Python 3.10+
- API keys:
  - Required: `VT_API_KEY` (VirusTotal v3)
  - Optional: `OPENAI_API_KEY` (for a two-line LLM explanation)

### Setup
1. Create and activate a virtual environment:
   - Windows PowerShell:
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Configure environment variables:
   - Copy `.env.example` to `.env`, then fill in `VT_API_KEY`.
   - Optionally set `OPENAI_API_KEY` for LLM explanation.

### Run
```bash
python app.py
```
Server listens on `http://127.0.0.1:5000`.

### Example usage with curl
- Prepare the sample body:
  - The file `sample_test.txt` contains a JSON body ready to send.
- Send request (Windows PowerShell):
  ```powershell
  curl -s -X POST http://127.0.0.1:5000/check `
       -H "Content-Type: application/json" `
       --data-binary "@sample_test.txt"
  ```
  On macOS/Linux use backslashes instead of backticks.

### Expected output (example)
```json
{
  "label": "SUSPICIOUS",
  "score": 3,
  "explanation": "Virus scan found positives for linked items.",
  "evidence": {
    "urls": [
      {
        "url": "http://bank-example.verify-online.xyz/login",
        "vt_summary": "0 positives",
        "whois_age_days": 12,
        "whois_registrar": "NameCheap, Inc."
      }
    ],
    "ips": []
  }
}
```
Notes:
- Exact values vary with live VirusTotal/WHOIS data.
- If rate-limited, `vt_summary` may show `error: rate_limited`.
- If WHOIS fails, `whois_age_days` becomes `null` and `whois_registrar` becomes `"error"`.

### Demo checklist
- Start server without visiting any URLs; only VT/WHOIS APIs are used.
- Confirm console logs show extraction, VT cache hits/misses, and scoring breakdown.
- Test with `sample_test.txt` via curl.
- Optionally set `OPENAI_API_KEY` to see a short LLM-based explanation. If the model call fails, the app falls back to a deterministic explanation.

