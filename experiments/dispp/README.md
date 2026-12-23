# DiSPP comparison

This Node.js research experiment implements the client, storage providers and login server in one process. It adds the complete protocol flows to the individual operations available in the original library. It does not depend on the unfinished TypeScript public interface. The base revision is `0bef1d7a958d0f5106e35a0a73ab566679084fcb`. The original evaluation's runner and raw data were unavailable, so treat these results as new measurements.

## Recorded run

[Client results](measurements/m3-max-node26-hkdf/results.md) · [Raw timings](measurements/m3-max-node26-hkdf/trials.csv) · [Summary](measurements/m3-max-node26-hkdf/summary.csv) · [Source hashes and environment](measurements/m3-max-node26-hkdf/environment.json) · [One provider](measurements/m3-max-node26-hkdf/series.tex) · [Multiple providers](measurements/m3-max-node26-hkdf/thresholds.tex)

The Apple M3 Max run used macOS 26.6.2 and Node.js 26.3.0. The measured code matches commit `b58123d`. To check this run, use `python3 verify.py measurements/m3-max-node26-hkdf` in this directory. Recompute figure labels from the unrounded CSV to avoid double rounding.

The [previous run](measurements/m3-max-node26/results.md) used the library’s password wrapper for Acar and tSPA. It charged 100,000 PBKDF2-SHA256 iterations per encrypted key or share even though these inputs were already cryptographic outputs. The new run uses HKDF-SHA512 for those inputs and remeasures all nine configurations. To verify the archived data with the original sources, run `python3 verify.py measurements/m3-max-node26` in a checkout of `3c5f2bd`.

## Reproduce

Use Node.js 26.3.0 to match the recorded run. On this Mac, Node.js 20.19.4 passed the functional tests but aborted in native RSA key-generation cleanup during a full run. No measurements from the interrupted run are included. Start from a checkout with the repository's tracked `node_modules/big-integer` (1.6.51) present. Install the experiment dependencies in this directory only.

```sh
cd experiments/dispp
npm ci --ignore-scripts --no-audit --no-fund
npm run bench
```

Use `npm test` to run just the correctness checks. A full run first executes the same checks, then writes a new timestamped directory under `results/`. The output includes per-trial times, summary statistics, a readable table and environment metadata with hashes for the measured source. No passwords, private keys or session keys are written. To cross-check a run with Python 3, pass the timestamped directory to `python3 verify.py` from this directory.

## Profiles

The entry point for a single trial is `comparison.mjs`. Names designate the protocol flows with the specific choices below. Timings are implementation-dependent. This code is for synthetic functional and performance tests only. It supplies no live authentication service or production security assurance.

| Scheme | Client registration | Client authentication |
|---|---|---|
| [Acar et al., §4.1](https://eprint.iacr.org/2013/167.pdf) | Generate separate RSA-2048 blind signing and login signing keys. Compute a local signature, encrypt the PKCS#8 login key and derive the account identifier. | Derive the identifier, run blind signing with the cloud provider, decrypt and import the login key, and sign the server challenge with RSASSA-PKCS1-v1_5/SHA-256. |
| Jarecki et al. | Run a blinded OPRF with the device, then enroll using the OPRF output as the OPAQUE input. | Repeat the device OPRF, then perform OPAQUE login. The device generates and holds its key. |
| [Bicakci et al., §6.2](https://carleton.ca/scs/wp-content/uploads/TR-11-07.pdf) | Obtain a deterministic salt by blind signing the username and password input with the provider. Derive the site password. | Repeat retrieval with an empty cache and derive the site password again. The signature server owns its key. This measures the secondary-device case. |
| [İşler and Küpçü, tSPA](https://eprint.iacr.org/2018/977.pdf) | Generate a random scalar, split with Shamir, encrypt each share under an independent OPRF-derived value and hash the secret with the server name. | Perform one OPRF and one decryption per participating provider, reconstruct from the actual participant indices, and compute the site hash. |
| [Gu et al., Figure 9](https://eprint.iacr.org/2024/1455.pdf#page=28) | Generate both 3HashTDH polynomials and encode shares. Evaluate the OPRF locally and derive the site input using HKDF-SHA512. The target performs both sides of OPAQUE registration locally after receiving the input. | Blind once, interpolate the responses and unblind, derive the site input, and perform OPAQUE login. The user does not reconstruct the key. |

The common comparison uses exactly one provider. Here k counts required responses, so Gu's t equals k − 1. A 1-of-1 Gu run has t = 0 and gives no threshold redundancy. The experiment separately evaluates tSPA and Gu with 2 of 5 and 5 of 10. The additional settings use the same implementations as the baseline.

## Code and choices

- The checked-in module `../../BrowserCrpyoLib.js` provides Acar login key generation, signing and verification, AES key import and Shamir splitting and reconstruction. Shamir uses the Ristretto scalar field with fresh coefficients and weights for the actual participating indices.
- For Acar's login key and each tSPA share, `storage.mjs` derives a 256-bit key using HKDF-SHA512 from the SHA-512 digest of the blind signature and the OPRF output, respectively. It uses separate scheme labels, a fresh 16-byte salt and a fresh 16-byte counter for Web Crypto AES-256-CTR. Gu also uses HKDF-SHA512 for its site input. These choices are confined to the experiment. The library’s password-based encryption functions are unchanged.
- The outer OPRFs share a Ristretto255/SHA-512 implementation across Jarecki, tSPA and Gu. Gu uses independent H1, H2 and H3 domains and a fresh common session identifier. This choice keeps the same group for the single-device and threshold flows. The OPAQUE-3DH implementation uses default key-based identities, site-bound context and Identity key stretching on the derived input. The fixture is [RFC 9807 Appendix C.1.1](https://www.rfc-editor.org/rfc/rfc9807.html#appendix-C.1.1), using the base OPRF from [RFC 9497](https://www.rfc-editor.org/rfc/rfc9497.html).
- Acar and Bicakci share a deterministic blind RSA implementation with dedicated 2048-bit keys, SHAKE256 full-domain message encoding, fresh masks and signature verification. Bicakci uses a 24-character base64url site password derived from SHA-512. The Acar measurement uses the original challenge-only signature. The alternative site-bound signature in the framework is a different variant.
- All exchange steps use local synthetic data. There is no network, user interface, database, protocol transport, persistent key storage or deployment hardening. Secure initialization and any protected channels are modeled by direct message delivery. The experiment does not evaluate channel security.

## Measurement

Each of 12 warm-up rounds and 100 measured rounds contains all nine configurations. The order rotates each round, along with the starting provider index. Each trial has a new random 16-byte input, new registration, fresh keys and one successful login. The clock is performance.now(). Each timed asynchronous client operation includes scheduling until it resolves. Key setup for the OPAQUE target, input creation, session ID selection, choice of participants and independent assertions are outside client timing. Provider operations are sequential.

Client registration includes storage preparation. Client authentication is the within-trial sum of retrieval and the final client login step. Provider work and login-server work are recorded separately. Compare client costs with the distribution of work in mind. In particular, Acar generates two RSA key pairs on the client and Gu creates the OPAQUE file on the target. An end-to-end latency ranking cannot be inferred from these client timings.

No outliers are removed. Each summary gives the arithmetic mean, median and nearest-rank 95th percentile. The tests include all minimum-size subsets for each threshold setting, the RFC enrollment and login messages and keys, local versus interactive signature and OPRF agreement, and end-to-end logins. Each measured trial also requires successful verification or matching derived inputs, export keys and session keys.

## Figure data

After verifying the results, run `python3 figure5.py <run-directory>` to emit PGFPlots coordinates and citations. This produces panel (a) for all five schemes with one provider. Add the --thresholds option for panel (b), which compares tSPA and Gu at 2 of 5 and 5 of 10. Both panels use the same vertical scale. Each label is rounded once from the unrounded client median.

For a standalone review preview, run `xelatex figure.tex` inside `measurements/m3-max-node26-hkdf/` with Times New Roman and PGFPlots available. The plot reads series.tex and thresholds.tex directly. Citation numbers in that preview correspond to the current journal draft.
