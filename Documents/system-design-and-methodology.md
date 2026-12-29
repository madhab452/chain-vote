## 3. System Design and Methodology

### 3.1 Choice of Programming Language and Tooling

Python was chosen as the programming language of the server for several reasons. The functions needed by the project, namely an HTTP server, SHA-256, PBKDF2 and secure random numbers, are part of the standard library, so the application runs with a single command and no packages need to be installed. Python code is also short and readable, which allows the whole system to be studied and explained. Finally, Python is free and open-source, which is consistent with a project built for education.

Rather than using a web framework or a public blockchain such as Ethereum, the project uses the built-in ThreadingHTTPServer and its own small blockchain written in Python. The browser side uses plain HTML, CSS and JavaScript, and election data is stored in JSON files. This kept the setup lightweight enough to run entirely on one laptop, and it left every step of the voting process visible to the author.

### 3.2 System Architecture

The test environment is a single computer. The Python server runs on it and listens on 127.0.0.1, port 8000. A web browser on the same machine connects to the server and is used by the administrator to manage the election and by the voter to cast a ballot. The server keeps its records in a local data directory. The architecture is shown in Figure 1.

![System architecture](images/architecture.png)

*Figure 1 — System architecture of the application.*

### 3.3 Roles of the Components

| Component | Description |
| --- | --- |
| Browser | Voting, admin and receipt-lookup pages. Creates the voting token and blinds it before it is sent. |
| Web server | app.py and node.py. Receive requests, queue votes and mine a block every 5 seconds. |
| Registrar | registrar.py. Checks the voter ID and access code and signs one blinded token for each voter. |
| Voting contract | voting_contract.py. Checks the signature and rejects a token that has already been used. |
| Blockchain | blockchain.py. Stores the votes in blocks linked by SHA-256 hashes, saved in chain.json. |

Because the application runs as a single node, the registrar, the voting contract and the blockchain reside in the same server process. The server therefore holds the only copy of the ledger. This is sufficient to demonstrate authorisation and tamper detection while keeping the configuration simple, but it does not provide the decentralisation of a public blockchain.

### 3.4 Voting Methodology

The voting approach is blind-signature authorisation with one-time tokens. The browser creates a random token and disguises it with a secret number, the registrar signs the disguised value after checking the voter, and the browser removes the disguise to obtain a signature on the original token. The registrar therefore approves a ballot without seeing it. Each accepted vote records a nullifier derived from the token, so that the same credential cannot be used twice. The accepted votes are then grouped into blocks, each protected by a Merkle root, the hash of the previous block and a proof of work of three leading zeros. The methodology for testing followed a simple cycle: start the server on an empty data directory, register the voters, send a valid or an invalid request, and compare the response with the expected result.

The order of the messages is shown in Figure 2. The first five steps issue the credential and the remaining steps cast and confirm the vote. The token leaves the browser only in step 6, after the registrar's part is complete.

![Sequence diagram](images/vote-sequence.png)

*Figure 2 — Sequence diagram of one vote.*

The structure of the ledger is shown in Figure 3. Each block stores the hash of the block before it. A change to a stored vote therefore changes the transaction hash, the Merkle root and the block hash, and the chain no longer passes validation.

![Block structure](images/blocks.png)

*Figure 3 — Blocks linked by the hash of the previous block.*
