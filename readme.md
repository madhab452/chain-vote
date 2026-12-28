# ChainVote — Blockchain-Based Secure Voting System

ChainVote is an educational, local blockchain voting prototype built with a Python backend and a browser-based vanilla JavaScript interface. It demonstrates how voter eligibility, RSA blind signatures, one-time voting tokens, transaction hashing, proof-of-work mining, and public ledger verification can work together.

> **Important:** ChainVote is a university/demo project, not a production election system. Do not use it for real elections or real personal data. Its local single-node design does not provide the governance, independent infrastructure, identity assurance, coercion resistance, operational security, or certification required for public elections.

## Table of contents

- [Features](#features)
- [How it works](#how-it-works)
- [Technology](#technology)
- [Project structure](#project-structure)
- [Requirements](#requirements)
- [Run locally](#run-locally)
- [Using the application](#using-the-application)
- [API overview](#api-overview)
- [Data and cryptography](#data-and-cryptography)
- [Persistent data](#persistent-data)
- [Security notes and limitations](#security-notes-and-limitations)
- [Troubleshooting](#troubleshooting)

## Features

- Create an election with a title and a list of candidates.
- Register eligible voters and issue individual access codes.
- Store salted PBKDF2-HMAC-SHA256 hashes of voter access codes rather than their normal stored form.
- Use RSA blind signatures so the registrar can authorize a voting token without seeing the unblinded token that is later submitted.
- Generate a cryptographically random 32-byte voting token in the browser.
- Validate election status, candidate selection, registrar signature, and duplicate-vote nullifiers.
- Store accepted votes as pending transactions before they are included in a mined block.
- Mine blocks using a configurable proof-of-work difficulty.
- Calculate transaction hashes and Merkle roots, and validate the ledger by replaying its transactions.
- Display election information, results, and transaction receipt status.
- Provide a public audit page that independently checks the downloaded ledger in the browser, including hashes, block links, proof of work, signatures, and tally.
- Provide an administrative interface for voter registration, mining pending transactions, and closing the election.

## How it works

1. **Election setup:** The application creates an election configuration containing an election ID, title, candidates, registrar public key, and mining difficulty.
2. **Voter registration:** An administrator registers a voter ID. The registrar generates an access code and stores a salt plus a PBKDF2 hash. The access code is provided to the administrator to share securely with that voter.
3. **Token creation:** The voter's browser creates a random 32-byte token and forms the message `election_id:token`.
4. **Blind-signature request:** The browser blinds the message using the registrar's RSA public key and sends the blinded value with the voter ID and access code to the registration endpoint.
5. **Authorization:** The registrar validates the voter and access code, ensures the voter has not already received a credential, and signs the blinded value. The registrar does not receive the original unblinded token.
6. **Vote submission:** The browser unblinds the signature and submits the candidate ID, token, and signature. The voting rules verify the signature and check that the token's nullifier has not already been used.
7. **Mining:** A valid vote becomes a pending transaction. The server mines pending transactions into a block every 5 seconds. The block is linked to the previous block and protected by proof of work.
8. **Verification:** The voter can use the transaction receipt to check its status. The public audit page downloads and independently verifies the ledger and recomputes the tally in the browser.

## Technology

| Component | Technology | Responsibility |
|---|---|---|
| Backend/server | Python 3 | HTTP server, API routes, election logic, registrar, blockchain and persistence |
| Frontend | HTML, CSS, vanilla JavaScript | Voter, administrator and public audit interfaces |
| Cryptography | Python standard library and browser Web Crypto API | RSA blind-signature operations, secure random values and SHA-256 |
| Ledger | Local JSON file | Blocks, transactions and election history |
| Mining | Python | Proof-of-work block creation |

The current implementation uses Python's standard library for the server and backend; it does not require Flask, Django, FastAPI, Express, a database server, or an Ethereum node.

## Project structure

The main implementation modules are:

```text
ChainVote/
├── app.py                 # HTTP server, static pages and JSON API
├── node.py                # Coordinates the election, registrar and blockchain
├── blockchain.py          # Transactions, hashes, Merkle roots, mining and validation
├── voting_contract.py     # Deterministic election and vote validation rules
├── blind_sig.py           # RSA key generation and blind-signature operations
├── register.py             # Voter registration and access-code handling
├── static/                 # Browser interface and JavaScript/CSS assets
│   ├── index.html          # Main voting page
│   ├── admin.html          # Administrator page
│   ├── verify.html         # Public audit and receipt verification page
│   └── ...                 # Frontend scripts and styles
└── data/                   # Created at runtime; persistent local application data
    ├── chain.json
    ├── registrar_key.json
    ├── voters.json
    └── demo_voters.txt     # May be created by demo seeding; keep private
```

The exact names and placement of frontend assets should match the paths referenced by the HTML files in your checkout. The `data/` directory is created by the application when it starts.

## Requirements

- Python 3.8 or later. Tested with Python 3.14.6.
- A modern browser with JavaScript and the Web Crypto API enabled.
- No third-party Python packages are required by the current standard-library server implementation.

Check your Python version:

```bash
python3 --version
```

## Run locally

1. Clone or download the project and open a terminal in the project directory (the directory containing `app.py`).

2. There is nothing to install. `requirements.txt` lists no third-party packages, because the server uses only the Python standard library.

3. Start the server:

```bash
python3 app.py
```

The first start takes a few seconds. It creates a registrar key, an election, an admin token and ten demo voters (`V001` to `V010`).

4. Get your login details from the data directory:

- Voter IDs and access codes: `data/demo_voters.txt`
- Admin token: `data/admin_token.txt` (also printed in the terminal)

5. Open the pages in your browser:

| Page | Address |
|---|---|
| Vote | `http://127.0.0.1:8000/` |
| Admin | `http://127.0.0.1:8000/admin` |
| Audit | `http://127.0.0.1:8000/verify` |

On the audit page, only the receipt lookup works at present. The browser audit and the tamper test are not implemented yet.

Press `Ctrl+C` to stop the server.

The first start creates the election. Later starts resume it, with its votes, voters, keys and admin token. Stopping the server with `Ctrl+C` or `kill` first mines any pending votes, so they are kept. A forced kill (`kill -9`), a crash or a power cut loses votes not yet mined.

The server keeps its state in `data/`, which git ignores.

### Start a new election

```bash
python3 app.py --new
```

This creates a new election, with a new registrar key, admin token and demo voters. The previous election is moved to `data/backup-<election-id>/`. Voters you added yourself are not carried over.

### Resume a previous election

Each election has an id of 16 characters. The server prints it when it starts. Stop the running server, then run:

```bash
python3 app.py --resume <election-id>
```

The current election is moved to a backup folder, and the chosen one is restored with its votes, voters, keys and admin token. If the id is not found, the command lists the saved ids and changes nothing.

An election replaced from the admin page is not backed up, so it cannot be resumed.

To change the port, the mining difficulty or the data directory:

```bash
python3 app.py --port 9000 --difficulty 4 --data mydata
```

A resumed election keeps its own difficulty.

## Using the application

### Administrator workflow

1. Open `/admin`.
2. Authenticate using the administrator token supplied by the running application.
3. Add eligible voter IDs. Share each generated access code with its intended voter through a safe, separate channel.
4. Confirm the election title and candidate list.
5. Submitted votes are mined automatically.
6. When voting should end, click **Mine pending votes and close election**.

### Voter workflow

1. Open the main page at `/`.
2. Enter the voter ID and access code supplied by the administrator when prompted.
3. Complete the blind-signature registration step.
4. Select a candidate and submit the vote.
5. Save the transaction receipt shown by the application.

### Public verification workflow

1. Open `/verify`.
2. Review the browser's ledger audit and recomputed tally.
3. Paste a 64-character hexadecimal receipt into the receipt checker to look up its status.
4. Use the tamper-test control to alter only the browser's local copy and observe whether the audit detects the change. The test should not modify the server's stored ledger.

> The exact screen labels may differ slightly depending on the frontend version in your checkout.

## API overview

The application exposes the following routes. Administrative routes require the `X-Admin-Token` header unless noted otherwise.

| Method | Endpoint | Purpose | Access |
|---|---|---|---|
| `GET` | `/api/info` | Election information and counts | Public |
| `GET` | `/api/chain` | Return the ledger and mining difficulty | Public |
| `GET` | `/api/results` | Return the current tally | Public |
| `GET` | `/api/tx/<hash>` | Look up a transaction by its 64-character receipt hash | Public |
| `POST` | `/api/register` | Request a blind signature for a voting credential | Voter flow |
| `POST` | `/api/vote` | Submit a vote transaction | Voter flow |
| `GET` | `/api/admin/voters` | List registered voter records/status | Admin |
| `POST` | `/api/admin/voters` | Register a voter and generate an access code | Admin |
| `POST` | `/api/admin/mine` | Mine pending transactions into a block | Admin |
| `POST` | `/api/admin/close` | Close the election | Admin |
| `POST` | `/api/admin/election` | Create/configure an election | Admin |

### Example public requests

```bash
curl http://127.0.0.1:8000/api/info
curl http://127.0.0.1:8000/api/results
curl http://127.0.0.1:8000/api/chain
```

### Example administrator request

Replace `YOUR_ADMIN_TOKEN` with the token for the running application:

```bash
curl -H "X-Admin-Token: YOUR_ADMIN_TOKEN" \
  http://127.0.0.1:8000/api/admin/voters
```

For POST requests, send a JSON body with `Content-Type: application/json`. Refer to the request handling in `app.py` and the relevant module for the exact fields accepted by each endpoint.

## Data and cryptography

The implementation uses the following key values and formats:

| Item | Size / format | Purpose |
|---|---|---|
| RSA modulus | 2048 bits (256 bytes) by default | Registrar's RSA key pair |
| RSA public exponent | `65537` (`0x010001`) | Public exponent |
| Browser voting token | 32 random bytes, 64 hex characters | One-time voting credential component |
| Election ID | 8 random bytes, 16 hex characters | Identifies an election |
| SHA-256 digest | 32 bytes, 64 hex characters | Transaction, block and nullifier hashes |
| Voter salt | 16 bytes | Salt for access-code hashing |
| PBKDF2-HMAC-SHA256 output | 32 bytes | Stored access-code hash |
| Vote message | 81 ASCII bytes | `election_id:token` |
| Nullifier input | 91 ASCII bytes | `nullifier|election_id|token` |

Hexadecimal strings are text representations: two hexadecimal characters represent one byte. A displayed hexadecimal value therefore occupies more characters than the underlying raw byte sequence.

The block transaction-count limit is 500 transactions; this is a count limit, not a fixed block-size limit in bytes. Actual JSON storage size depends on the number and contents of transactions.

## Persistent data

The application stores its local state in the selected data directory (default: `data/`). Main files include:

- `chain.json` — the persisted blockchain and transactions.
- `registrar_key.json` — the registrar RSA key material. Treat this as highly sensitive.
- `voters.json` — voter registration metadata, salts, password hashes and issuance status.
- `demo_voters.txt` — may be created by demo seeding and can contain plaintext demo access codes.

Back up these files only when needed for the project demonstration. Do not commit private keys, voter records, access codes, or live election data to Git.

## Security notes and limitations

- **Educational prototype only:** the local Python node is not a distributed, independently governed blockchain network.
- **Identity verification:** a voter ID and access code demonstrate possession of issued credentials; they do not independently prove a person's real-world identity.
- **Blind-signature implementation:** the browser and Python implementations must use exactly the same message-to-integer/hash construction. Verify that both sides implement the same FDH algorithm before relying on signature interoperability. A mismatch can cause valid-looking registration flows to fail signature verification.
- **Key protection:** `registrar_key.json` contains private signing material. Restrict access and never publish it.
- **Demo credentials:** the demo seeding feature may write access codes in plaintext to `demo_voters.txt`. Keep this file private and exclude it from version control.
- **Admin token:** protect the administrator token. Do not expose it in screenshots, public repositories, or client-side source code.
- **Local transport:** use the application on localhost for the classroom demo. Do not expose the development server to the public internet without a proper security review and deployment design.
- **Privacy:** blind signatures are intended to reduce the registrar's ability to link a signed token to a voter, but they do not guarantee complete anonymity. Browser/device metadata, network logs, timing, coercion, and operational mistakes can still reveal information.
- **No production assurance:** the project has not been represented as legally certified, formally verified, independently audited, coercion-resistant, or suitable for binding public elections.

## Troubleshooting

### Port 8000 is already in use

Run the server on another port:

```bash
python3 app.py --port 9000
```

Then open `http://127.0.0.1:9000`.

### Browser cryptography is unavailable

Use the local `http://127.0.0.1` address rather than opening the HTML file directly with `file://`. The browser's Web Crypto API requires a secure context; localhost is treated as a secure context by modern browsers.

### A vote is pending

A submitted vote stays pending for up to about 5 seconds, until the server mines it. Check its receipt again.

### A receipt cannot be found

Confirm that the full 64-character hexadecimal receipt was copied correctly and that the vote transaction has been included in the chain.

### The chain fails validation after a restart

Do not manually edit `chain.json` or `registrar_key.json`. Restore a consistent backup or start a fresh demo data directory if you are comfortable losing the existing local election data.

---

## Academic use

This project is intended to demonstrate concepts in software security, cryptographic authorization, transaction integrity, proof of work, and independent ledger verification. For an academic submission, include screenshots of the voter flow, administrator actions, mined blocks, receipt lookup, successful audit, and a tamper-test result, alongside a discussion of the limitations above.
