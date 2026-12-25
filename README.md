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
| **Turn proof into a report.** Attach requests to a finding and save it all in Markdown, with passwords and tokens hidden. | **Read what is encoded.** Paste a token, Base64, hex, a link or JSON and see what is inside. |

- **Scope comes first.** You write what a program lets you test, and what it doesn't. A request to anywhere else is not sent.
- **See what is left.** CometBelt lists the addresses that pages point to and you haven't opened. The moon fills up as you open them.
- **Bring what your browser recorded.** Open a HAR file, saved from the network panel of any browser. Only what is in scope comes in.
- **Keep track of what you learn.** Training holds your labs, notes and study time, the same in every project.
- **Make the belt yours.** Drag the pockets to the order you like.

To look around without a project, choose **Look around an example** in the first window, or **Help → Open the Example**.

![The first window, with a comet drawn in hot dots and the text "What are you exploring?"](docs/welcome.png)

| Shortcut | |
| --- | --- |
| ⌘1 to ⌘8 | Open a pocket of the belt |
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

The app doesn't collect anything and has no account. It only uses the internet to send the requests that you send.

Projects stay on your Mac, in `~/Library/Application Support/CometBelt`, in files that only your user can read. They are not encrypted, and they hold everything you sent and received, including passwords and cookies.

Reports hide sign-in headers, cookies, tokens, and fields named like a password or a key. Personal data and secrets with other names are not recognized, so read a report before you send it.

## Known limits

- The Binaries, Network and Passwords pockets have no tools yet.
- It sends one request at a time. It has no proxy to intercept a browser, and no scanner.
- Redirects are shown, not followed. Cookies are never sent by themselves: put them in the headers.
- macOS writes some headers on its own, such as `Host`, `Content-Length` and `Connection`.
- Sites with a certificate that macOS doesn't trust don't open.
- An answer is read up to 2 MB, and its first 100,000 characters are kept.
- Addresses are found in the HTML of pages, not in scripts.

## What comes next

Tools for the Binaries, Network and Passwords pockets, and a proxy to see what your browser sends. Tell us what you miss the most in an [issue](https://github.com/guimilreu/CometBelt/issues).

## Development

| File | What's inside |
| --- | --- |
| `Sources/CometBelt/Core` | Everything without a screen: scope, requests, timeline, decoder and report. |
| `Sources/CometBelt/Hunt.swift` | What is open, and what was known at each moment. |
| `Sources/CometBelt/Sky.swift` | The dark panel, with the comet and the moon. |
| `Sources/CometBelt/Belt.swift` | The belt and its pockets. |

The project has no external dependencies.

```bash
swift test    # scope, reports, real requests to a local server, and the real window
```

To ask for something or report a problem, open an [issue](https://github.com/guimilreu/CometBelt/issues).

## License

[MIT](LICENSE)
