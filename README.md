<p align="center">
  <img src="docs/icon.png" width="128" alt="">
</p>

<h1 align="center">CometBelt</h1>

<p align="center">A Mac app for bug bounty and authorized security testing: requests, proof and reports in one place.</p>

![A project open in the app: the findings that are ready, a moon that fills as pages are opened, and the day drawn as the tail of a comet](docs/map.png)

**You explore. It remembers everything, and stays in scope.**

## What you can do

| | |
| --- | --- |
| ![](docs/web.png) | ![](docs/past.png) |
| **Send requests and read the answers.** Change the method, headers and body, then edit and send again. Every one is kept. | **Go back in time.** Drag the comet, and the whole project shows what you knew at that moment. |
| ![](docs/report.png) | ![](docs/decode.png) |
| **Turn proof into a report.** Write the summary, steps, impact and fix, attach requests, and save it all in Markdown with passwords and tokens hidden. | **Read what is encoded.** Paste a token, Base64, hex, HTML, a link or JSON, and keep going from any result. |
| ![](docs/training.png) | ![](docs/browser.png) |
| **Keep track of what you learn.** Your labs, notes and study time, the same in every project. | **Browse with a window for each account.** What pages in scope send and receive is kept, and any request or answer can wait for you to change or drop it. |
| ![](docs/trace.png) | ![](docs/repeat.png) |
| **See where your input comes back.** Type one word in a site. CometBelt shows each place it reaches, and which symbols came with it. | **Repeat a request.** Write `{{value}}` where it changes and paste a list. The answers that are different stand out. |

- **Scope comes first.** You write what a program lets you test, and what it doesn't. A request to anywhere else is not sent.
- **See what is left.** CometBelt lists the addresses that pages point to and you haven't opened. The moon fills up as you open them.
- **Use the browser you have.** The Browser pocket opens the Chrome, Edge, Brave or Chromium of your Mac with a profile of its own for each account, so it never touches yours. Pages out of scope open too, but nothing about them is read, changed or kept.
- **Change what goes and what comes.** In Browser → Rules, set headers, bodies and statuses, serve your own version of a file, or run a script before the page does.
- **Read the code of a site.** Browser → Code lists the scripts, the addresses and keys inside of them, the places worth reading, the original files when there is a source map, and what changed since your last visit.
- **Look inside of a page.** See the messages that pages send to each other and who listens, and read or edit cookies, storage and databases.
- **Record the steps.** Use the site, and each click and field becomes a numbered step with a picture, ready for the report. Passwords, cards and codes are hidden.
- **Start from a schema.** Bring in an OpenAPI or GraphQL file, and get a request ready for each thing the API can do. Nothing is sent until you send it.
- **Check who is let in.** In Web → Access, replay one request or an account's pages as Signed out, another account's browser cookies and headers, another environment, or custom headers. Answers that match the baseline stand out, can be compared side by side, and go straight into a report with secrets hidden.
- **Compare two answers.** See only what is different between them.
- **Use another browser, or a phone.** Turn on the proxy in Web → Proxy. It opens HTTPS only for the sites in scope. Everything else goes through without being read.
- **Find more pages.** CometBelt reads the `robots.txt` and the sitemaps of the sites in scope, and lists the addresses they publish. It guesses nothing.
- **Report the way the program asks.** Paste its template once, and each part of a finding goes under the right title.
- **Bring what your browser recorded.** Open a HAR file, saved from the network panel of any browser. Only what is in scope comes in.
- **Use a request again.** Save it in a folder, and write `{{name}}` where the value changes from one account or server to another.
- **Move from Postman.** Bring in its collections and environments. Any request can also be copied as cURL.
- **Capture traffic and inspect services.** Run live packet capture or open PCAP/PCAPNG files with Wireshark-style display filters, protocol layer dissection and Follow TCP Stream, plus concurrent in-scope port scanning, multi-version TLS (1.0–1.3) checks and full DNS wire queries (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `CAA`).
- **Reverse engineer binaries and mobile apps.** Open a Mach-O, ELF, PE, `.app`, `.ipa` or `.apk` for ARM64/x86_64/Dalvik disassembly, Pseudo-C decompilation with renaming and comments, interactive Control Flow Graphs, bidirectional Xrefs, Shannon entropy maps, wildcard hex search & live binary patching, cyclic pattern offsets, manifest exploration and side-by-side binary diffing.
- **Audit passwords, hashes and tokens.** Run multi-core offline verification (dictionary, Hashcat-style mutation rules, masks, combinator, batch `user:hash` and native bcrypt `$2a/$2b/$2y`), measure token randomness with per-position entropy graphs and FIPS 140-2 / Chi-Square tests, edit and sign JWTs, and generate strong credentials.
- **Make the belt yours.** Drag the pockets to the order you like.

To look around without a project, choose **Look around an example** in the first window, or **Help → Open the Example**.

![The first window, with a comet drawn in hot dots and the text "What are you exploring?"](docs/welcome.png)

| Shortcut | |
| --- | --- |
| ⌘1 to ⌘9 | Open a pocket of the belt |
| ⌘[, ⌘] | Earlier, later |
| ⌘0 | Back to now |

## Install

You need macOS 15 or later.

### Ready-made app

1. Download `CometBelt.zip` from [Releases](https://github.com/guimilreu/CometBelt/releases) and drag the app to your Applications folder.
2. Open the app. It isn't signed with a paid Apple certificate, so macOS blocks it the first time. Go to **System Settings → Privacy & Security** and click **Open Anyway**.

### Build it yourself

You need Xcode 26 or later.

```bash
git clone https://github.com/guimilreu/CometBelt.git
cd CometBelt
scripts/build-app.sh
open build/CometBelt.app
```

## Only test what you are allowed to

Use CometBelt on your own systems, on practice labs, and on programs that give you permission, inside their rules. The scope is there to prevent accidents. It doesn't replace reading the rules of the program.

## Privacy

The app doesn't collect anything and has no account. It only uses the internet to send the requests that you send, to read the lists of addresses when you ask for more pages, and to pass on what your browser sends while the proxy is on. The Browser pocket runs the browser already on your Mac, which also talks to its maker the way it always does.

The proxy listens only on your Mac. To open HTTPS it makes a certificate authority, different on each Mac, with the key in your keychain. Nothing trusts it until you choose to, and you should remove it when you no longer use the proxy.

Projects stay on your Mac, in `~/Library/Application Support/CometBelt`, in files that only your user can read. They are not encrypted, and they hold everything you sent and received, including passwords and cookies. So do the profiles of the accounts, and the pictures of the recordings.

Reports hide sign-in headers, cookies, tokens, and fields named like a password or a key. Personal data and secrets with other names are not recognized, so read a report before you send it.

## Known limits

- From Postman come addresses, headers, bearer tokens, and raw or form bodies. Scripts, files and other kinds of sign-in are left out.
- It has no scanner. Web sends one request at a time, Repeat sends a list of up to 500 values in order, and Access checks up to 100 unique requests of an account in order, at most 10 in a second. Both stop when you say so, when the site asks to slow down, and after three requests without an answer.
- The Browser pocket needs Chrome, Edge, Brave or Chromium on the Mac. Pictures, fonts, styles and films are not kept.
- Trace finds the word as you wrote it. If a site encodes it as a whole, for example in Base64, it isn't found. Code run by `eval` is not seen.
- OpenAPI and GraphQL schemas come in as JSON: not YAML, and not the GraphQL language. For GraphQL, that is the answer to the introspection query.
- The proxy speaks HTTP/1.1 and WebSocket. It keeps the opening of a WebSocket, not its messages, and holds requests, not answers. The Browser pocket does both. It takes requests up to 20 MB.
- Apps and sites that only accept their own certificate don't open through the proxy.
- Finding more pages takes up to 40 requests at a time, and doesn't read compressed sitemaps.
- Redirects are shown, not followed. Cookies are never sent by themselves: put them in the headers.
- macOS writes some headers on its own, such as `Host`, `Content-Length` and `Connection`.
- Sites with a certificate that macOS doesn't trust don't open in Web (Network → TLS still inspects the certificate).
- An answer is read up to 2 MB, and its first 100,000 characters are kept.
- The list of pages not opened comes from the HTML of pages. The addresses inside of scripts are in Browser → Code.
- Live packet capture on macOS requires read access to `/dev/bpf*` (e.g. Wireshark's ChmodBPF) or a one-time macOS administrator prompt via `tcpdump`.
- Binaries includes a native ARM64/x86_64/Dalvik disassembler, Pseudo-C lifter, CFG builder, Xrefs and live hex patcher, and can detect external tools (`objdump`, `nm`, `radare2`, `jadx`, `Ghidra`) if installed.
- Passwords runs all verification locally on your Mac across CPU cores and never tests logins over the network.

## What comes next

Schemas in YAML, and deeper binary disassembly. Tell us what you miss the most in an [issue](https://github.com/guimilreu/CometBelt/issues).

## Development

| File | What's inside |
| --- | --- |
| `Sources/CometBelt/Core` | Everything without a screen: scope, requests, proxy, the talk with the browser, network, binaries, passwords, timeline, decoder and report. |
| `Sources/CometBelt/Hunt.swift` | What is open, and what was known at each moment. |
| `Sources/CometBelt/Chrome.swift`, `BrowserWindow.swift` | The browser windows, one for each account. |
| `Sources/CometBelt/Sky.swift` | The dark panel, with the comet and the moon. |
| `Sources/CometBelt/Belt.swift` | The belt and its pockets. |

The project has no external dependencies.

```bash
swift test    # scope, reports, real requests, a real proxy and a real browser on your Mac, and the real window
```

To ask for something or report a problem, open an [issue](https://github.com/guimilreu/CometBelt/issues).

## License

[MIT](LICENSE)
