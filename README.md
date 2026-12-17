<a href="https://send.makseong.com"><img src="docs/hero.png" alt="send.makseong.com: a password as a link that opens once, encrypted in your browser" width="100%"></a>

# send.makseong.com

[![Try it](https://img.shields.io/badge/Try_it-send.makseong.com-111111?style=flat-square)](https://send.makseong.com)
[![CI](https://github.com/makseong/send/actions/workflows/ci.yml/badge.svg)](https://github.com/makseong/send/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2563eb?style=flat-square)](LICENSE)
[![No dependencies](https://img.shields.io/badge/dependencies-none-22c55e?style=flat-square)](send-crypto.mjs)

Send a password, an API key or any short text as a link that opens once, or a few times you choose. The text is encrypted in your browser; the server stores only ciphertext it cannot read.

Use it at **[send.makseong.com](https://send.makseong.com)**. Free, no sign-up.

This repository is here so you do not have to take that on trust. The encryption runs from [`send-crypto.mjs`](send-crypto.mjs), and the site serves that exact file, unminified, at [send.makseong.com/send-crypto.mjs](https://send.makseong.com/send-crypto.mjs). Compare them yourself:

```sh
curl -s https://send.makseong.com/send-crypto.mjs | diff - send-crypto.mjs && echo same
```

CI runs the same comparison on every push.

## How it works

1. Your browser makes a random 256-bit key and encrypts the text with AES-256-GCM. The text is padded to a multiple of 256 bytes first, so the stored size does not tell how long a password is.
2. The key goes into the part of the link after `#`. Browsers never send that part to a server.
3. The server gets the ciphertext and a SHA-256 hash of a proof derived from the key (HKDF-SHA256). It cannot derive the key from either.
4. To open the link, the browser sends the proof. The server hands the ciphertext out only to a matching proof, so a link cut short in a chat does not use the text up. After the last allowed view the ciphertext is deleted.
5. Opening takes a press of a button: chat apps that fetch a link for a preview do not run the page, have no key and cannot use up a view.

**Passphrase (optional).** The passphrase is stretched with PBKDF2-SHA256, 600,000 rounds, and mixed with the link key. The server keeps the salt and a hash of a check value that needs both the link key and the passphrase, so it cannot try passphrases on its own. Five wrong tries delete the ciphertext.

**Status link.** A second, private link with its own random key. It shows whether the text was opened and lets the sender delete it. It cannot read the text.

**Requests.** The studio can ask a client for a secret: the request link carries a P-256 public key, the client's browser encrypts the answer to it (ECDH, HKDF, AES-256-GCM), and only the private key in the studio's own link can read it.

## What the server stores

Per link: the ciphertext, a hash of the proof, the number of views left, the time of the first opening, the expiry, and, if set, the passphrase salt, the check hash and the count of wrong tries. Never the key, the passphrase or the text. The full table is in [`server/schema.sql`](server/schema.sql).

- The ciphertext is cleared on the last view, on delete from the status link, or after five wrong passphrases. The rest of the row stays until the expiry (one hour, one day or one week) so the links can say what happened, then it is deleted.
- The table lives in its own database that is left out of backups.
- MariaDB overwrites the space of deleted rows (`innodb_immediate_scrub_data_uncompressed`). Its redo and undo logs are overwritten in turn, not at once.
- No request logs: nginx logging is off for this host, and the app logs only "created" and "opened", without ids or addresses.

## What this does not protect against

- Someone who gets the whole link before the person it was meant for. Use a passphrase, or watch the status link.
- A compromised device on either end.
- A server that is changed to serve different JavaScript. That is why the file is public and the comparison above exists; a browser extension that pins file hashes would close the gap fully.

## In this repository

| File | What |
| --- | --- |
| `send-crypto.mjs` | all encryption, as served |
| `test/` | tests: `node --test test/*.test.mjs`, Node 22 or newer, no dependencies |
| `server/` | the server side of the site, for reading: storage, the API route and the table. It is part of a larger Next.js app and does not run on its own |

## Security issues

Write to the address on [makseong.com/contact](https://makseong.com/contact). Please do not open a public issue for a vulnerability.

## License

[MIT](LICENSE). Made by [makseong](https://makseong.com), a development studio.
