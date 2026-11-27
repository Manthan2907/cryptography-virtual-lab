# SSL/TLS Overview - Virtual Laboratory Experiment

## Aim
Study and simulate the basic architecture and working of the SSL/TLS protocol between a client and a server. Simulate the SSL/TLS handshake process and demonstrate the sequence of messages exchanged between the client and server.

## Features & Implementation
This virtual lab provides a complete client-side simulation of the TLS 1.2 and TLS 1.3 handshake protocols, leveraging the browser's native **Web Crypto API**.

- **Real Cryptography**: Generates P-256 ECDH key pairs, derives shared secrets, and performs AES-GCM encryption/decryption on application data.
- **Sequence Diagram & Animations**: Animated visualization of packet exchange between Client and Server lifelines.
- **Packet Inspector**: Clicking any packet in the sequence diagram reveals the simulated payload (Version, Randoms, Cipher Suites, Key Shares).
- **Interactive Scenarios**: Configurable failure and attack scenarios (Expired Certificate, MITM Forged Cert, Tampered Finished Message).
- **Event Log & Export**: A time-stamped log tracks all cryptographic state changes, which can be exported as a PDF lab report.

## Inputs
- **TLS Version**: `TLS 1.3 (1-RTT)` or `TLS 1.2 (2-RTT)`
- **Key Exchange**: `ECDHE` or `RSA (Static)`
- **Scenario**: `Normal (Success)`, `Expired Certificate`, `Man-in-the-Middle (Forged Cert)`, or `Tampered Finished Message`
- **Application Data**: Plaintext message entered by the user after handshake completion

## Outputs
- **Sequence Diagram & State Indicators**: Ordered handshake stages (`ClientHello`, `ServerHello`, `Certificate`, `KeyShare` / `ServerKeyExchange`, `Finished`, or fatal `Alert`) and client/server cryptographic state
- **Packet Inspector & Observations Table**: Clickable message payloads, timestamped event log, RTT count, and encrypted/decrypted application data
- **PDF Report & Quiz Score**: Downloadable `SSL_TLS_Lab_Report.pdf` and 10-question assessment score

## Test Cases
| # | Configuration | Expected Result |
|---|---|---|
| 1 | `TLS 1.3`, `Normal (Success)` | Completes in `1.0` RTT, status `Established`, enables encrypted Application Data exchange |
| 2 | `TLS 1.2`, `Normal (Success)` | Completes in `1.5` RTT across 10 handshake messages, status `Established` |
| 3 | `Expired Certificate` | Aborts at Certificate stage with `Certificate Expired!`, status `Failed` |
| 4 | `Man-in-the-Middle (Forged Cert)` | Aborts with `Fatal: Bad Certificate (MITM detected)`, status `Failed` |
| 5 | `Tampered Finished Message` | Aborts with `Fatal: Bad Record MAC (Tampered)`, status `Failed` |

## File Structure
- `index.html`: The HTML view with semantic tabs (Aim, Theory, Procedure, Simulation, Observations, Quiz, References, Feedback).
- `style.css`: Custom animations, layout grids, and sequence diagram components.
- `script.js`: Core simulation logic, Web Crypto API abstractions, dynamic TLS 1.2/1.3 state machines, and quiz handler.
- `README.md`: Module documentation, inputs, outputs, and test cases.

## How to Run Locally
From the repository root, start a local HTTP server:

```bash
python3 -m http.server 8000
```

Then open `http://localhost:8000/experiments/ssl-tls/index.html` in a modern browser.

## Dependencies
- Standard `css/` and `js/common.js`, `js/students-roster.js`, `js/crypto-feedback.js`, `js/feedback.js` from the repository framework.
- `jspdf` loaded via CDN for PDF export functionality.
