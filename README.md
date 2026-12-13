# no-captcha-proxy

![Claude asks Chrome to sign in; the website answers with a CAPTCHA; Chrome sends a screenshot to GLM and gets the clicks back; Claude gets success](docs/flow.png)

Don't stress your Claude with CAPTCHAs. no-captcha-proxy sends every CAPTCHA your Claude's browser hits to a vision model on OpenRouter (Kimi K3.1 Pro by default, any other you pick) and clicks the answer, so your Claude gets a clean sign-in.

## Set it up with a single prompt

1. **Get an OpenRouter key** at https://openrouter.ai/settings/keys and add a few dollars of credit (expect $0.3 per 100 captchas). Set it in your shell profile:
   ```sh
   export OPENROUTER_API_KEY=sk-or-...
   ```
   Or, to read it from a password manager only when a CAPTCHA first shows up, set a command that prints it:
   ```sh
   export OPENROUTER_API_KEY_CMD='op read "op://Private/OpenRouter/credential"'
   ```
2. **Choose site blocklist.** The proxy won't solve on sites in `CAPTCHA_BLOCKLIST`. Set it in your shell profile:
   ```sh
   export CAPTCHA_BLOCKLIST="default, example.com, login.example.org"   # built-in list of 81 sites plus 2 sites
   export CAPTCHA_BLOCKLIST="accounts.google.com, slack.com"            # only these 2 sites
   export CAPTCHA_BLOCKLIST=""                                          # no blocklist
   ```
3. **Let Claude Code install the rest.** Paste this prompt:
   ```text
   Set up no-captcha-proxy for your browser. Clone https://github.com/curusarn/no-captcha-proxy
   to ~/git/no-captcha-proxy and install chrome-devtools-mcp (npm). Register a user-scope MCP
   server named chrome-devtools that runs
     python3 ~/git/no-captcha-proxy/captcha-proxy.py chrome-devtools-mcp --headless --experimentalVision
       --chromeArg="--user-agent=<a normal, non-headless Chrome user agent for my installed Chrome version>"
   with OPENROUTER_API_KEY (or OPENROUTER_API_KEY_CMD) and CAPTCHA_BLOCKLIST (if set) passed through from my environment.
   Then run
     python3 ~/git/no-captcha-proxy/selftest.py <that same command>
   and show me its RESULT line. It should say PASS.
   ```
   Restart Claude Code. That's all: the proxy is now Claude's browser tool, so Claude uses it without being told. A CAPTCHA is solved before the tool result reaches Claude, which only sees one added line saying so.

## How it works

A stdio MCP proxy in front of [chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp). After each click, key press or page load it looks for a visible reCAPTCHA or hCaptcha challenge, or an unticked "I'm not a robot" checkbox, also when the CAPTCHA sits in frames nested inside other sites' frames (Stripe's payment form puts its hCaptcha three frames deep). When it finds one, it screenshots it, asks the model which tiles (or, on hCaptcha's single-picture challenges, which thing) to click, clicks them and presses VERIFY, repeating until the CAPTCHA passes. A drag puzzle it can't do gets swapped for a new challenge. Only then does the tool result go back to Claude.

- `captcha-proxy.py`: the proxy and the solve loop (screenshot, decide, `click_at`,
  VERIFY, repeat). It counts success by reCAPTCHA's own token, and re-opens a
  challenge that Google rejected and hid.
- `captcha-solve.py`: one round, which sends the screenshot to `moonshotai/kimi-k3.1-pro`
  and turns the answer into clicks. It also holds `BLOCKLIST`, the sites the proxy
  never solves on. It works as a CLI too: `captcha-solve.py --url <page> <screenshot.png>`.

## Options

- `CAPTCHA_MODEL`: any vision model on OpenRouter (default `moonshotai/kimi-k3.1-pro`).
- If something doesn't work: the log is `~/.cache/captcha-proxy.log`, and `python3 selftest.py <browser MCP command>` checks the setup on Google's reCAPTCHA demo page.

Use it for an agent's normal tasks with your own accounts, never for bulk sign-ups,
scraping or getting around a site's limits. Most sites' terms forbid getting past
their bot checks, and Google and Microsoft lock accounts that sign in through
automation. That is why their sign-ins are on the blocklist by default.
