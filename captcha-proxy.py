#!/usr/bin/env python3
"""captcha-proxy <chrome-devtools-mcp command...>

A stdio MCP proxy in front of chrome-devtools-mcp that passes CAPTCHAs on its
own, so agents never have to. After each tool call that can bring one up (a
click, a key press, a navigation), it looks for a visible reCAPTCHA / hCaptcha
challenge or an unticked challenge checkbox. If one is there and the page is
not blocklisted (CAPTCHA_BLOCKLIST, else BLOCKLIST in captcha-solve.py), it solves it with GLM (screenshot ->
captcha-solve.decide -> click_at -> VERIFY, repeated) before returning the
tool's result, with one line added saying what happened.

Usage: put it in front of the MCP command, e.g.
  OPENROUTER_API_KEY=... captcha-proxy.py chrome-devtools-mcp --experimentalVision ...
or, to read the key only when a CAPTCHA first shows, OPENROUTER_API_KEY_CMD='op read ...'.
chrome-devtools-mcp must run with --experimentalVision (click_at). Neither is
passed on to the MCP or Chrome. Log: ~/.cache/captcha-proxy.log.
"""
import asyncio
import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
spec = importlib.util.spec_from_file_location("captcha_solve",
                                              os.path.join(HERE, "captcha-solve.py"))
solver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(solver)

LOG = os.path.expanduser("~/.cache/captcha-proxy.log")
# The browser MCP's handshake (initialize and tools/list answers), saved from its first start, so
# later sessions get them without starting it: the MCP (node, ~80 MB) and Chrome start only at the
# first other request. Every Claude session starts this proxy, and most never use the browser.
CACHE_DIR = os.path.expanduser("~/.cache/captcha-proxy")
# Tools after which a CAPTCHA can show up, and whether it can appear late
# (an invisible reCAPTCHA pops its challenge a moment after a submit click).
WATCH = {"click": True, "click_at": True, "press_key": True, "fill_form": True,
         "type_text": True, "navigate_page": False, "new_page": False}
# When Google distrusts the IP it chains new challenges forever; 20 rounds did no better than 10 (2026-11-05).
MAX_ROUNDS = int(os.environ.get("CAPTCHA_MAX_ROUNDS", "10"))

CHECK_JS = r"""() => {
  const vis = f => { const r = f.getBoundingClientRect();
    return r.width > 40 && r.height > 40 &&
      f.checkVisibility({opacityProperty: true, visibilityProperty: true}); };
  const q = s => [...document.querySelectorAll(s)];
  return {
    url: location.href,
    challenge: q('iframe[src*="/recaptcha/api2/bframe"], iframe[src*="/recaptcha/enterprise/bframe"], iframe[src*="hcaptcha.com"][src*="frame=challenge"]').some(vis),
    checkbox: q('iframe[src*="/recaptcha/api2/anchor"]:not([src*="size=invisible"]), iframe[src*="/recaptcha/enterprise/anchor"]:not([src*="size=invisible"]), iframe[src*="hcaptcha.com"][src*="frame=checkbox"], iframe[src*="challenges.cloudflare.com"]').some(vis),
    present: q('iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare.com"]').length > 0,
    frames: q('iframe').some(vis),
  };
}"""
# The same three kinds, told by a frame's URL, for CAPTCHA frames nested in other frames (Stripe:
# page > js.stripe.com hcaptcha-inner > b.stripecdn.com HCaptcha.html > hcaptcha.com frame=challenge),
# which the page's own document can't look into.
CHALLENGE_URL = re.compile(r"/recaptcha/(api2|enterprise)/bframe|hcaptcha\.com/.*frame=challenge")
CHECKBOX_URL = re.compile(r"/recaptcha/(api2|enterprise)/anchor(?!.*size=invisible)|hcaptcha\.com/.*frame=checkbox"
                          r"|challenges\.cloudflare\.com")
CAPTCHA_URL = re.compile(r"recaptcha|hcaptcha|challenges\.cloudflare\.com")
# Runs in the frame that holds the iframes passed in (evaluate_script with uids): is each one shown?
VIS_JS = r"""(...els) => ({vis: els.map(f => { const r = f.getBoundingClientRect();
  return r.width > 40 && r.height > 40 &&
    f.checkVisibility({opacityProperty: true, visibilityProperty: true}); })})"""
# How long to wait for a CAPTCHA that is on the page but not shown yet (an invisible reCAPTCHA
# pops its challenge a moment after a submit click; Stripe's hCaptcha after Pay).
LATE_WAIT = 2.4


# reCAPTCHA's own verdict: a token once Google accepted, "" while not, null
# where there is no reCAPTCHA API (hCaptcha, Turnstile).
TOKEN_JS = r"""() => { const g = window.grecaptcha && (window.grecaptcha.enterprise || window.grecaptcha);
  if (!g || !g.getResponse) return {token: null};
  try { return {token: g.getResponse() || ""}; } catch (e) { return {token: null}; } }"""
# Re-opens an invisible reCAPTCHA's challenge after Google rejected a round and hid it.
REOPEN_JS = r"""() => { const g = window.grecaptcha && (window.grecaptcha.enterprise || window.grecaptcha);
  try { g.execute(); return {ok: true}; } catch (e) { return {ok: false}; } }"""


def log(*a):
    try:
        with open(LOG, "a") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%S ") + " ".join(map(str, a)) + "\n")
    except Exception:
        pass


def with_chrome_args(cmd):
    """chrome-devtools-mcp's command with Chrome told not to announce automation: Puppeteer starts
    it with navigator.webdriver = true, which CAPTCHA risk checks read as a bot, so even a right
    answer can be refused (Stripe's hCaptcha after a solved challenge, 2026-12-13)."""
    flag = "--disable-blink-features=AutomationControlled"
    if any("chrome-devtools-mcp" in os.path.basename(a) for a in cmd[:3]) and \
            not any(flag in a for a in cmd):
        return [*cmd, f"--chromeArg={flag}"]
    return cmd


class Proxy:
    def __init__(self, cmd):
        self.cmd = with_chrome_args(cmd)
        self.child = None
        self.child_lock = asyncio.Lock()
        self.child_reader = None
        self.init_msg = None             # the agent's initialize request, replayed to a late child
        self.hs = {}                     # handshake answers seen from the child, for the cache
        self.hs_ids = {}                 # agent request id -> "initialize" / "tools/list"
        self.pending = {}      # our own request id -> future
        self.held = {}         # agent request id -> future (response we post-process)
        self.n = 0
        self.checkbox_done = set()   # (pageId, url) where we already ticked a checkbox
        self.out_lock = asyncio.Lock()

    async def write_out(self, msg):
        async with self.out_lock:
            sys.stdout.buffer.write((json.dumps(msg) + "\n").encode())
            sys.stdout.buffer.flush()

    async def write_child(self, msg):
        self.child.stdin.write((json.dumps(msg) + "\n").encode())
        await self.child.stdin.drain()

    async def call(self, name, args, timeout=60):
        self.n += 1
        rid = f"captcha-proxy-{self.n}"
        fut = asyncio.get_running_loop().create_future()
        self.pending[rid] = fut
        await self.write_child({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                                "params": {"name": name, "arguments": args}})
        msg = await asyncio.wait_for(fut, timeout)
        return msg.get("result") or {}

    @staticmethod
    def text(result):
        return "\n".join(c.get("text", "") for c in result.get("content", [])
                         if c.get("type") == "text")

    async def state(self, page, wait):
        """What CAPTCHA the page shows: {url, challenge, checkbox, present}, looking into nested
        frames too. wait: give one that is present but not shown yet a moment to show."""
        deadline = time.monotonic() + (LATE_WAIT if wait else 0)
        while True:
            st = await self.js(page, CHECK_JS)
            if "url" not in st:
                return None
            shown = st["challenge"] or (st["checkbox"] and (page, st["url"]) not in self.checkbox_done)
            if not shown and st.get("frames"):
                nested = await self.nested_state(page)
                if nested:
                    st["nested"] = True
                    for k in ("challenge", "checkbox", "present"):
                        st[k] = st[k] or nested[k]
                    shown = st["challenge"] or (st["checkbox"] and (page, st["url"]) not in self.checkbox_done)
            if shown or not st["present"] or time.monotonic() >= deadline:
                return st
            await asyncio.sleep(0.4)

    async def nested_state(self, page):
        """CAPTCHA frames inside other frames, found in the page's accessibility snapshot (which
        walks every frame, cross-origin ones too). A frame counts as shown when its iframe and every
        iframe around it is shown, each checked in its own frame. None when there is no such frame."""
        snap = self.text(await self.call("take_snapshot", {"pageId": page}))
        stack, frames = [], []      # stack: (depth, uid, role, frame-host uid); frames: (url, [iframe uids])
        for line in snap.splitlines():
            m = re.match(r"( *)uid=(\S+) (\S+)", line)
            if not m:
                continue
            depth = len(m.group(1))
            while stack and stack[-1][0] >= depth:
                stack.pop()
            uid, role = m.group(2), m.group(3)
            # The frame a node lives in is told by the nearest RootWebArea above it.
            host = next((s[1] for s in reversed(stack) if s[2] == "RootWebArea"), None)
            if role == "RootWebArea" and stack and stack[-1][2] == "Iframe":
                url = (re.search(r' url="([^"]*)"', line) or [None, ""])[1]
                chain = [(s[1], s[3]) for s in stack if s[2] == "Iframe"]
                if CAPTCHA_URL.search(url) and len(chain) > 1:   # a top-level one CHECK_JS sees
                    frames.append((url, chain))
            stack.append((depth, uid, role, host))
        if not frames:
            return None
        # One evaluate per frame that holds iframes on these chains.
        by_host = {}
        for _, chain in frames:
            for uid, host in chain:
                by_host.setdefault(host, set()).add(uid)
        vis = {}
        for host, uids in by_host.items():
            uids = sorted(uids)
            r = await self.call("evaluate_script", {"pageId": page, "function": VIS_JS, "args": uids})
            m = re.search(r"(\{.*\})", self.text(r), re.S)
            try:
                shown = json.loads(m.group(1))["vis"] if m and not r.get("isError") else []
            except Exception:
                shown = []
            vis.update(zip(uids, shown))
        out = {"challenge": False, "checkbox": False, "present": True}
        for url, chain in frames:
            if all(vis.get(uid) for uid, _ in chain):
                out["challenge"] |= bool(CHALLENGE_URL.search(url))
                out["checkbox"] |= bool(CHECKBOX_URL.search(url))
        return out

    async def js(self, page, fn):
        r = await self.call("evaluate_script", {"pageId": page, "function": fn})
        m = re.search(r"(\{.*\})", self.text(r), re.S)
        try:
            return json.loads(m.group(1)) if m else {}
        except Exception:
            return {}

    async def screenshot(self, page):
        r = await self.call("take_screenshot", {"pageId": page})
        for c in r.get("content", []):
            if c.get("type") == "image":
                return base64.b64decode(c["data"])
        m = re.search(r"(/\S+\.png)", self.text(r))   # saved to a file instead
        if m and os.path.exists(m.group(1)):
            return open(m.group(1), "rb").read()
        return None

    async def click(self, page, p):
        await self.call("click_at", {"pageId": page, "x": p[0], "y": p[1]})
        await asyncio.sleep(0.3)

    async def solve(self, page, st):
        """Runs the GLM loop on page. Returns the line added to the result."""
        hit = solver.blocked(st["url"])
        if hit:
            log("blocklisted", st["url"])
            return (f"[captcha-proxy] A CAPTCHA is showing on {st['url']}, which is on "
                    f"the blocklist ({hit}; CAPTCHA_BLOCKLIST or captcha-solve.py): it was left alone. "
                    "Route around it or do without.")
        log("solving", page, st)
        loop = asyncio.get_running_loop()
        errors, last_verify = 0, None
        for rnd in range(1, MAX_ROUNDS + 1):
            png = await self.screenshot(page)
            if not png:
                return "[captcha-proxy] A CAPTCHA is showing, but no screenshot came back."
            try:
                d = await loop.run_in_executor(None, solver.decide, png)
            except solver.SolveError as e:
                log("solver error", e)
                errors += 1
                if errors >= 3 or "OPENROUTER_API_KEY" in str(e):   # no key: stop, don't ask again
                    return f"[captcha-proxy] A CAPTCHA is showing; the solver failed: {e}"
                continue          # a malformed answer: look again
            log("round", rnd, json.dumps(d))
            for p in d["points"]:
                await self.click(page, p)
            last_verify = d["verify_point"] or last_verify   # GLM sometimes omits it
            if d["then"] == "verify" and last_verify:
                await self.click(page, last_verify)
                await asyncio.sleep(2.5)
            elif d["then"] == "screenshot":
                await asyncio.sleep(4 if d["points"] else 2)
            elif d["then"] == "cannot" and d["reload_point"]:
                await self.click(page, d["reload_point"])
                await asyncio.sleep(2)
            st = await self.state(page, wait=True) or {}
            if st.get("challenge"):
                continue
            tok = (await self.js(page, TOKEN_JS)).get("token")
            if tok:
                log("solved", page, rnd)
                return (f"[captcha-proxy] A CAPTCHA appeared and was solved automatically "
                        f"({rnd} round{'s' if rnd > 1 else ''}, {solver.MODEL}). Take a new snapshot: "
                        "the page has moved on since this result.")
            if tok == "":
                if st.get("checkbox"):
                    continue          # an unticked checkbox: next round ticks it
                # Rejected and hidden by Google: bring the challenge back.
                log("rejected, reopening", page)
                await self.js(page, REOPEN_JS)
                await asyncio.sleep(1.5)
                continue
            if d["then"] == "done":
                # The model sees no CAPTCHA left (a ticked hCaptcha checkbox stays on the page).
                self.checkbox_done.add((page, st.get("url")))
            if not st.get("checkbox") or (page, st.get("url")) in self.checkbox_done:
                log("gone (no reCAPTCHA API to confirm)", page, rnd)
                return (f"[captcha-proxy] A CAPTCHA appeared and is gone after {rnd} "
                        "automatic GLM round(s). Take a new snapshot.")
            if d["then"] == "screenshot" and len(d["points"]) == 1:
                self.checkbox_done.add((page, st.get("url")))
        log("gave up", page)
        return (f"[captcha-proxy] A CAPTCHA appeared; automatic solving gave up after "
                f"{MAX_ROUNDS} rounds. It is still on the page.")

    async def handle(self, msg):
        rid = msg["id"]
        name = msg["params"].get("name")
        args = msg["params"].get("arguments") or {}
        fut = asyncio.get_running_loop().create_future()
        self.held[rid] = fut
        await self.write_child(msg)
        resp = await fut
        try:
            res = resp.get("result")
            if res is not None and not res.get("isError"):
                page = args.get("pageId")
                if page is None:   # new_page: the new page is the selected one
                    m = re.search(r"^(\d+): .*\[selected\]", self.text(res), re.M)
                    page = int(m.group(1)) if m else None
                if page is not None:
                    st = await self.state(page, wait=WATCH[name])
                    if st and (st["challenge"] or (
                            st["checkbox"] and (page, st["url"]) not in self.checkbox_done)):
                        note = await self.solve(page, st)
                        res.setdefault("content", []).append({"type": "text", "text": note})
        except Exception as e:   # never break the agent's tool call
            log("error", repr(e))
        await self.write_out(resp)

    def cache_path(self, proto):
        """The handshake cache for this MCP command, its installed version and the client's protocol."""
        exe = shutil.which(self.cmd[0]) or self.cmd[0]
        try:
            real = os.path.realpath(exe)
            stamp = f"{real}:{os.stat(real).st_mtime_ns}"
        except OSError:
            return None
        key = hashlib.sha1(json.dumps([self.cmd, stamp, proto]).encode()).hexdigest()[:16]
        return os.path.join(CACHE_DIR, f"handshake-{key}.json")

    def cached(self):
        p = self.init_msg and self.cache_path(self.init_msg.get("params", {}).get("protocolVersion"))
        try:
            with open(p) as f:
                return json.load(f)
        except Exception:
            return None

    def save_handshake(self):
        p = self.init_msg and self.cache_path(self.init_msg.get("params", {}).get("protocolVersion"))
        if not p or "initialize" not in self.hs or "tools/list" not in self.hs:
            return
        try:
            os.makedirs(CACHE_DIR, exist_ok=True)
            tmp = p + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.hs, f)
            os.replace(tmp, p)
        except Exception as e:
            log("handshake cache", repr(e))

    async def ensure_child(self, replay):
        """Starts the MCP if it isn't running. replay: send it the agent's handshake first (the
        agent already got the cached answers)."""
        async with self.child_lock:
            if self.child:
                return
            env = {k: v for k, v in os.environ.items()
                   if k not in ("OPENROUTER_API_KEY", "OPENROUTER_API_KEY_CMD")}
            self.child = await asyncio.create_subprocess_exec(
                *self.cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                limit=64 * 1024 * 1024, env=env)
            self.child_reader = asyncio.create_task(self.from_child())
            if replay and self.init_msg:
                self.n += 1
                rid = f"captcha-proxy-{self.n}"
                fut = asyncio.get_running_loop().create_future()
                self.pending[rid] = fut
                await self.write_child({**self.init_msg, "id": rid})
                await asyncio.wait_for(fut, 60)
                await self.write_child({"jsonrpc": "2.0", "method": "notifications/initialized"})
                log("started the browser MCP at the first request")

    async def answer(self, msg, result):
        await self.write_out({"jsonrpc": "2.0", "id": msg["id"], "result": result})

    async def from_agent(self):
        reader = asyncio.StreamReader()
        await asyncio.get_running_loop().connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
        while line := await reader.readline():
            try:
                msg = json.loads(line)
            except Exception:
                continue
            method = msg.get("method")
            if not self.child:
                if method == "initialize":
                    self.init_msg = msg
                    c = self.cached()
                    if c:
                        await self.answer(msg, c["initialize"])
                        continue
                elif method == "tools/list" and (c := self.cached()):
                    await self.answer(msg, c["tools/list"])
                    continue
                elif method == "ping" and "id" in msg:
                    await self.answer(msg, {})
                    continue
                elif method and method.startswith("notifications/"):
                    continue          # nothing to tell an MCP that isn't running
                await self.ensure_child(replay=method != "initialize")
            if method in ("initialize", "tools/list") and "id" in msg:
                self.hs_ids[msg["id"]] = method
            if method == "tools/call" and "id" in msg and \
                    msg.get("params", {}).get("name") in WATCH:
                asyncio.create_task(self.handle(msg))
            else:
                await self.write_child(msg)
        if self.child:
            self.child.stdin.close()

    async def from_child(self):
        while line := await self.child.stdout.readline():
            try:
                msg = json.loads(line)
            except Exception:
                continue
            rid = msg.get("id")
            if "method" not in msg and rid in self.pending:
                self.pending.pop(rid).set_result(msg)
            elif "method" not in msg and rid in self.held:
                self.held.pop(rid).set_result(msg)
            else:
                if "method" not in msg and rid in self.hs_ids and "result" in msg:
                    self.hs[self.hs_ids.pop(rid)] = msg["result"]
                    self.save_handshake()
                await self.write_out(msg)

    async def run(self):
        await self.from_agent()
        if self.child:
            await self.child_reader
            await self.child.wait()


if __name__ == "__main__":
    asyncio.run(Proxy(sys.argv[1:]).run())
