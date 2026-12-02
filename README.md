# LogHound

**Local, AI-assisted DFIR log analysis.** Point LogHound at a log file, let a local LLM triage it, read the findings, ask follow-up questions in a chat pane, and download a plain-text report - all offline on your own machine.

No cloud APIs, no API keys, no log data leaving your system.

## Features

- **Web UI served locally** (`http://127.0.0.1:8000`) with a file-path input, one-click analysis, results pane and chat pane.
- **Supports `.csv`, `.txt` and `.log`** files (UTF-8 / UTF-16 / Windows-1252 encodings, common timestamp formats, configurable CSV delimiters).
- **Deterministic parsing first**: line counts, time range, severity counts, top source IPs, normalized message templates and a ranked sample of suspicious lines - computed in Python, not by the LLM.
- **Chunked LLM analysis**: suspicious excerpts are split into bounded windows, analyzed separately, then reduced into one incident-style assessment. Large files are never dumped whole into the model.
- **Grounded chat with task tools**: ask questions or give tasks - search all lines, count matches, build a timeline, list top IPs/users/paths, extract IOCs, inspect line context, and aggregate CSV columns. Queries are executed deterministically over the full file in Python; the LLM interprets the results.
- **Text report**: every analysis writes a timestamped `.txt` report to `reports/` including the file's SHA-256 hash, profile statistics, suspicious lines and the LLM assessment.
- **Prompt-injection aware**: log content is treated as untrusted data; instruction-like text inside logs is reported as possible log injection, never followed.
- **Fully local model**: runs on [Ollama](https://ollama.com) - works air-gapped once the model is pulled.
- **Read-only by design**: LogHound never modifies the analyzed file.

## How it works

```
file path ──> parser (Python, streaming)          ──> profile: stats, templates,
              hash, encoding, timestamps              suspicious line sample
                                                        │
                                          chunk (≤12 KB excerpts, ≤3 chunks)
                                                        │
                                    local LLM (Ollama) map pass per chunk
                                                        │
                                    local LLM reduce pass -> assessment
                                                        │
                     results pane + chat (grounded) + reports/*.txt
```

## Requirements

- Python 3.10+
- [Ollama](https://ollama.com/download) installed and running
- A pulled model. Default: **Qwen3 4B** (~2.5 GB download, ~4 GB RAM while loaded). On an 8 GB RAM laptop, close heavy apps during analysis; a CPU-only machine will take a few minutes per analysis.

## Quickstart

1. Install Ollama and pull the model:

   ```
   ollama pull qwen3:4b
   ```

2. Create the virtual environment and install dependencies (from the repo root):

   ```
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```

3. Start the server - either `start.bat`, or:

   ```
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

4. Open http://127.0.0.1:8000, paste an absolute file path (try one of the files in `samples/`), and press **Analyze**.

The status dot in the header shows whether Ollama is reachable and the configured model is pulled.

## Configuration

Set environment variables before starting the server:

| Variable | Default | Purpose |
|---|---|---|
| `LOGHOUND_MODEL` | `qwen3:4b` | Any Ollama model name, e.g. `qwen2.5:3b` (lighter) |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama server address |
| `LOGHOUND_NUM_CTX` | `8192` | Context window per request |
| `LOGHOUND_CHUNK_CHARS` | `12000` | Approx. characters per analyzed excerpt |
| `LOGHOUND_MAX_CHUNKS` | `3` | Maximum excerpts analyzed per file |
| `LOGHOUND_REPORT_TOKENS` | `1400` | Token budget for the final report |
| `LOGHOUND_CHAT_TOKENS` | `400` | Token budget for each chat answer |
| `LOGHOUND_TIMEOUT` | `900` | Per-request timeout in seconds (CPU inference is slow) |

## Security notes

- The server binds to `127.0.0.1` only - it is not reachable from the network.
- The file-path input is intentionally powerful (it reads any local file you have access to); keep the server local-only.
- Log files are **untrusted input**. They can contain attacker-planted instruction text; LogHound wraps log data in `<LOG>` delimiters and instructs the model to treat it as data. Treat every LLM output as a lead to verify, not as fact.
- Reports written to `reports/` are gitignored - they contain analyzed log content.

## Limitations

- LLM findings can be wrong, incomplete, or over-confident. LogHound is a triage accelerator, not a replacement for established tooling or analyst judgment.
- On CPU-only machines the default model generates at only a few tokens per second: a full analysis can take several minutes and chat replies up to ~2-3 minutes. A GPU makes it far faster.
- CSV files are assumed to have a header row.
- Analysis time scales with log size and excerpt budget; CPU-only machines are slow.
- One analysis runs at a time per server instance.

## Project structure

```
app/
  main.py        FastAPI app, job endpoints, chat endpoint
  log_parser.py  streaming csv/txt/log parser and profiler
  analyzer.py    Ollama client, chunk -> map -> reduce pipeline, grounded chat
  report.py      plain-text report writer
  static/        index.html, style.css, app.js
samples/         sample logs for testing
reports/         generated reports (gitignored)
```

## License

[MIT](LICENSE)
