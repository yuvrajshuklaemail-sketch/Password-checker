# Password Strength Checker & Generator

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?style=for-the-badge&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Tests](https://img.shields.io/badge/Tests-73%20Passing-brightgreen?style=for-the-badge)
![Deploy](https://img.shields.io/badge/Vercel-Ready-000000?style=for-the-badge&logo=vercel)
![Dependencies](https://img.shields.io/badge/Runtime%20Deps-Zero-success?style=for-the-badge)

A zero-dependency Python security CLI, library, and **Vercel-ready WSGI web application** that evaluates password strength using both combinatorial pool entropy and true Shannon entropy, detects common/leetspeak/sequential/repeated patterns, estimates offline brute-force crack time, and generates cryptographically secure random passwords and 256-word XKCD-style passphrases.

## Problem It Solves

Most people reuse predictable passwords (`password123`, `Qwerty!2025`, `P@ssw0rd`) without knowing how quickly modern offline hardware can crack them. This tool provides measurable entropy analysis, pattern-aware scoring (0–100), human-readable crack-time estimates, and CSPRNG-backed password and passphrase generation — both locally in the terminal and deployed as a zero-storage web app on Vercel.

## Features

| Feature | Description |
|---|---|
| **Dual Entropy Math** | Computes pool-based combinatorial entropy (`L * log2(N)`) and true Shannon entropy (`-L * sum(p_i * log2(p_i))`) |
| **Offline Crack-Time Estimate** | Translates effective entropy into human-readable crack time at 10B guesses/sec |
| **Pattern & Breach Detection** | Detects 108 common passwords, leetspeak substitutions (`P@ssw0rd`), trivial suffixes (`Password2026!`), forward/reverse sequences (`1234`, `4321`, `qwer`), repeated characters (`aaa`), and repeated short patterns (`ababab`) |
| **Secure Password Generator** | Uses Python's `secrets` module (OS CSPRNG) with guaranteed class coverage, Fisher-Yates shuffle, and ambiguous-character exclusion (`0/O`, `1/l/I`) |
| **256-Word Passphrase Generator** | XKCD-936 style passphrases sampled from 256 curated unambiguous words (8.0 bits/word) without duplicates by default |
| **High-Efficiency Vercel Web App** | Single zero-dependency WSGI entrypoint (`server:app`) with in-memory static caching, `ETag` / `304 Not Modified`, `gzip` compression, strict CSP, and `Cache-Control: no-store` on `/api/*` |
| **Accessible CLI & Web UI** | CLI honors `NO_COLOR`, TTY auto-detection, `--plain` ASCII mode, and `--json`; Web UI supports WAI-ARIA keyboard tabs (`ArrowLeft`/`ArrowRight`/`Home`/`End`), screen-reader announcements, `aria-busy`, reduced motion, and 4.5:1+ contrast |

## Architecture

```text
vercel.json           Vercel config: Python WSGI entrypoint bundle rules + strict CSP & no-store headers
pyproject.toml        Project metadata & [tool.vercel] entrypoint = "server:app"
server.py             Vercel WSGI entrypoint (`app` / `application`) & local dev server
public/               WCAG 2.2 AA frontend (served cached + gzipped with ETag)
├── index.html        Semantic HTML5 tabbed UI (Check, Generate, Passphrase)
├── styles.css        High-contrast responsive styles + prefers-reduced-motion
└── app.js            Modular XSS-safe DOM updates with cached refs & AbortController
main.py               Thin CLI entry point delegating to src.cli.main()
src/
├── __init__.py       Public package exports
├── models.py         TypedDicts (AnalysisResult, CharacterBreakdown) & validation constants
├── wordlists.py      Immutable common-password set, sequential 4-char lookup set, 256-word list
├── analyzer.py       Single-Counter entropy, pattern detection, scoring, and crack-time estimation
├── generator.py      CSPRNG password and passphrase generators with strict bounds validation
├── display.py        Accessible, NO_COLOR/plain-aware, ANSI-sanitizing terminal renderer
├── cli.py            Interactive menu loop + argparse subcommands (check, generate, passphrase)
└── web_api.py        Zero-dependency WSGI JSON API + cached/gzipped static asset server
tests/                73 unit, security, accessibility, CLI, and HTTP/WSGI integration tests
```

## Deploy to Vercel

Zero build command and zero external packages are required.

```bash
npm i -g vercel
vercel --prod
```

Or push to GitHub, import at [vercel.com/new](https://vercel.com/new), and deploy directly — Vercel automatically loads `server:app` via `pyproject.toml`.

## Run Locally

```bash
# Web App (runs the exact same WSGI `app` deployed to Vercel)
python3 server.py

# Interactive CLI (hides password input on TTYs; use --show-input to echo)
python3 main.py

# Screen-reader-friendly plain ASCII mode
python3 main.py --plain

# Scriptable subcommands
printf 'password123\n' | python3 main.py check --stdin --json
python3 main.py generate -l 20 --exclude-ambiguous --json
python3 main.py passphrase -w 5 -s "_" --json
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT License
