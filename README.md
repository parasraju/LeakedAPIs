# API Instructor

<p align="center">
  <img alt="API Instructor" src="assets/banner.svg" width="720">
</p>

<p align="center">Scan GitHub for exposed API keys with a live dashboard.</p>

<p align="center">
  <a href="https://github.com/parasraju/LeakedAPIs"><img alt="Top language is Python" src="https://img.shields.io/github/languages/top/parasraju/LeakedAPIs"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/github/license/parasraju/LeakedAPIs"></a>
  <a href="https://flask.palletsprojects.com/"><img alt="Requires Flask 3.0.0 or newer" src="https://img.shields.io/badge/Flask-%3E%3D3.0.0-000000?logo=flask&logoColor=white"></a>
</p>

## Why

`scan` searches GitHub for strings that match known API key patterns and writes each hit to SQLite. `dashboard` reads that file and serves it in Flask.

## Screenshot

<p align="center">
  <img alt="Terminal output of python main.py --help" src="assets/cli-help.svg" width="680">
</p>

The image is the stdout of `python main.py --help`. The window title is the command that produced it.

## Install

```bash
pip install -r requirements.txt
```

## Usage

### Scan

`scan` requires at least one GitHub personal access token.

```bash
python main.py scan -t <github_token>
```

| Flag | Description |
| --- | --- |
| `-t`, `--tokens` | GitHub personal access tokens. Required. |
| `-o`, `--output` | SQLite database path. Default is `found_keys.db`. |
| `-s`, `--services` | Service names to scan for. Default is all of them. |
| `--max-pages` | Maximum pages per query. Default is 50. |
| `--delay` | Seconds between requests. Default is 3.0. |

### Dashboard

Start the dashboard on the default host.

```bash
python main.py dashboard --port 5000
```

Open http://127.0.0.1:5000.

Pass `-t` when the dashboard should scan in the background.

```bash
python main.py dashboard -t <github_token> --port 5000
```

| Flag | Description |
| --- | --- |
| `--port` | Dashboard port. Default is 5000. |
| `--host` | Dashboard host. Default is `127.0.0.1`. |
| `-t`, `--tokens` | GitHub tokens for a background scan. |
| `-o`, `--output` | SQLite database path. Default is `found_keys.db`. |
| `-s`, `--services` | Service names to scan for. |
| `--max-pages` | Maximum pages per query. Default is 20. |
| `--delay` | Seconds between requests. Default is 5.0. |

### Providers, keys, and models

These commands read the local provider registry. The reference is [Provider reference](docs/PROVIDERS.md).

```bash
python main.py providers
python main.py keys
python main.py validate openai
python main.py validate
python main.py models
python main.py models --alias deepseek:reasoner
python main.py models --discover groq
```

`keys` prints configured keys with the secret masked. `validate` checks one provider, or every configured provider when you omit the name. It uses `--key` when you pass one, and the provider environment variable otherwise. `models --discover` calls the provider and needs that provider's API key in the environment.

`python migrate.py` copies a legacy `found_keys.json` file into SQLite.

## Features

- `scan` stores matches in `found_keys.db`.
- `dashboard` serves those matches on `127.0.0.1:5000`.
- `providers`, `keys`, `models`, and `validate` inspect the local provider registry.
- `services` prints the names the GitHub scanner matches.

`python main.py services` prints these names:

OpenAI, HuggingFace, Anthropic, Stripe, GitHub, GoogleGemini, TelegramBot, DiscordBot, SendGrid, GitLab, Notion, Linear, Mailgun, Mapbox, SlackBot, AWSKey, Pinecone, Supabase, Firebase, Cloudflare, Sentry, Twilio, OpenRouter, xAI, DeepSeek, Groq, TogetherAI, Cerebras, Replicate, Perplexity.

Dashboard routes are `/api/providers`, `/api/models`, `/api/keys/status`, `/api/health`, `/api/validate/<provider>` (POST), and `/api/models/discover` (POST).

## License

The project software is licensed under the [MIT License](LICENSE).
