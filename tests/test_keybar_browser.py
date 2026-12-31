"""The web terminal page on a phone (device width and "desktop site") and on a desktop, in a real Chromium.
Skipped without Chromium and Playwright (a failure with REQUIRE_BROWSER=1).

The real static/terminal.html with the real scripts, stylesheets and vendored xterm is served to the browser by request
interception at a made-up host: no portal process, no socket, nothing leaves the machine. The WebSocket is a stub that
records what the page sends. "Desktop site" is emulated as Android Chrome does it: a desktop User-Agent and the viewport
meta tag ignored, so the 980px layout is drawn at a scale of about 0.42 on a 412px wide screen. The soft keyboard and
browser toolbar are a stand-in for visualViewport with a smaller height (and a non-zero offsetTop); pinch zoom is the
browser's own page scale.

What it proves: the key bar ends at the bottom of the visual viewport; pinch zoom does not resize the terminal, also
when the window is rotated or resized or the page is reloaded while zoomed in; rotating the phone is not taken for a
pinch; in desktop-site mode the key bar and header buttons are at least 40px on screen at 412px (at 320px the key bar
buttons are about 37px wide, so that Esc to the right arrow fit) and the default text is larger without being stored;
the device-width key bar and the whole desktop-with-mouse page keep their metrics; the header controls are inside the
screen at 320, 360 and 412px; the arrows send their sequences on real touch taps; the header's keyboard button is shown
on touch screens only, blurs and refocuses the input field and sends nothing. It cannot prove that a real phone raises its keyboard, or Android's zoom towards a focused field.

Run: PLAYWRIGHT_BROWSERS_PATH=... REQUIRE_BROWSER=1 <venv with playwright>/bin/python tests/test_keybar_browser.py
"""

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
ORIGIN = "https://terminal.test"
failures = []

OFFLINE_ARGS = [
    "--no-sandbox", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
    "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-default-apps",
    "--disable-field-trial-config", "--no-first-run", "--disable-domain-reliability", "--no-pings",
    "--disable-breakpad", "--disable-client-side-phishing-detection", "--safebrowsing-disable-auto-update",
    "--no-proxy-server",
]

DESKTOP_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
PHONE_UA = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 "
            "Mobile Safari/537.36")

# A stub WebSocket that records what the page sends, and a visualViewport whose fields a test can override.
INIT = """
window.__sent = [];
window.WebSocket = class {
    static OPEN = 1;
    constructor() { this.readyState = 1; setTimeout(() => this.onopen && this.onopen(), 10); }
    send(d) { window.__sent.push(JSON.parse(d)); }
    close() {}
};
(() => {
    const real = window.visualViewport;
    const fake = new EventTarget();
    window.__vv = {};
    for (const k of ['width', 'height', 'scale', 'offsetTop', 'offsetLeft']) {
        Object.defineProperty(fake, k, { get: () => k in window.__vv ? window.__vv[k] : real[k] });
    }
    for (const t of ['resize', 'scroll']) real.addEventListener(t, () => fake.dispatchEvent(new Event(t)));
    window.__fakeViewport = fake;
    Object.defineProperty(window, 'visualViewport', { get: () => fake });
})();
"""

STATE = """() => {
    const v = window.visualViewport;
    const bar = document.getElementById('keybar').getBoundingClientRect();
    return {
        scale: v.scale, width: v.width, height: v.height, top: v.offsetTop,
        layoutWidth: window.innerWidth,
        barTop: bar.top, barBottom: bar.bottom,
        cols: term.cols, rows: term.rows, font: term.options.fontSize,
        stored: localStorage.getItem('portal.terminal.fontsize'),
        vvHeight: document.documentElement.style.getPropertyValue('--vv-height'),
        sizes: window.__sent.filter(m => m.type === 'resize').map(m => [m.cols, m.rows]),
    };
}"""

BUTTONS = """(selector) => [...document.querySelectorAll(selector)].filter(b => b.offsetParent !== null).map(b => {
    const r = b.getBoundingClientRect(), s = getComputedStyle(b), svg = b.querySelector('svg');
    return { name: b.dataset.key || b.dataset.mod || b.dataset.text || b.dataset.action || b.id || b.title,
             left: r.left, right: r.right, width: r.width, height: r.height,
             fontSize: s.fontSize, minHeight: s.minHeight, padding: s.padding,
             icon: svg ? getComputedStyle(svg).width : '' };
})"""

HEADER = ".terminal-controls button, .terminal-controls select"
KEYBOARD = "#keyboard-button"


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({str(detail)[:400]})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


def skip(reason):
    """No browser run is possible here. Exit 0 with a "skip:" line, unless REQUIRE_BROWSER=1 is set (the release
    checklist sets it): then this is a failure with exit code 3, so a skipped run is never read as a pass."""
    if os.environ.get("REQUIRE_BROWSER") == "1":
        print(f"FAIL: REQUIRE_BROWSER=1 and this run would skip: {reason}")
        sys.exit(3)
    print("skip: " + reason)


def page_html(desktop_site):
    html = (STATIC / "terminal.html").read_text(encoding="utf-8")
    for key, value in (("SERVICE_NAME", "a connection with a rather long name"), ("SERVICE_ID", "1"),
                       ("CONN_TYPE", "ssh"), ("WS_PATH", "/ws/user-connection/1")):
        html = html.replace("{{" + key + "}}", value)
    if desktop_site:                                    # Android's "desktop site" ignores the viewport meta tag
        html = re.sub(r'<meta name="viewport"[^>]*>', "", html)
    return html


class Page:
    def __init__(self, browser, desktop_site=False, stored=None, **context):
        self.context = browser.new_context(**context)
        self.errors = []
        html = page_html(desktop_site)

        def serve(route):
            path = route.request.url[len(ORIGIN):].split("?")[0] if route.request.url.startswith(ORIGIN) else None
            if path == "/terminal":
                return route.fulfill(content_type="text/html", body=html)
            if path and path.startswith("/api/"):
                return route.fulfill(content_type="application/json", body="{}")
            if path and path.startswith("/static/") and ".." not in path and (ROOT / path[1:]).is_file():
                return route.fulfill(path=str(ROOT / path[1:]))
            return route.fulfill(status=404, body="")

        self.page = self.context.new_page()
        self.page.route("**/*", serve)
        self.page.add_init_script(INIT)
        if stored is not None:
            self.page.add_init_script(f"localStorage.setItem('portal.terminal.fontsize', '{stored}')")
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.goto(ORIGIN + "/terminal")
        self.page.wait_for_function("window.__sent.some(m => m.type === 'resize')")
        self.cdp = self.context.new_cdp_session(self.page)
        self.settle()

    def settle(self):
        self.page.wait_for_timeout(450)                 # longer than the 100 ms refit debounce and a zoom

    def state(self):
        return self.page.evaluate(STATE)

    def buttons(self, selector):
        return self.page.evaluate(BUTTONS, selector)

    def viewport_stub(self, **fields):
        """A soft keyboard or a browser toolbar: the visual viewport changes, the layout viewport does not."""
        self.page.evaluate("""(f) => { Object.assign(window.__vv, f);
            window.__fakeViewport.dispatchEvent(new Event('resize'));
            window.__fakeViewport.dispatchEvent(new Event('scroll')); }""", fields)
        self.settle()

    def viewport_reset(self):
        self.page.evaluate("""() => { window.__vv = {};
            window.__fakeViewport.dispatchEvent(new Event('resize')); }""")
        self.settle()

    def pinch(self, scale):
        self.cdp.send("Emulation.setPageScaleFactor", {"pageScaleFactor": scale})
        self.settle()

    def tap(self, selector):
        """A real touch on the middle of an element (scrolled into the key bar's view first)."""
        self.page.evaluate("s => document.querySelector(s).scrollIntoView({block: 'nearest', inline: 'nearest'})", selector)
        # CDP takes CSS pixels of the viewport, the same as getBoundingClientRect (also below a page scale of 1)
        x, y = self.page.evaluate("""s => { const r = document.querySelector(s).getBoundingClientRect();
            return [r.left + r.width / 2, r.top + r.height / 2]; }""", selector)
        point = {"x": x, "y": y}
        self.cdp.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [point]})
        self.cdp.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
        self.page.wait_for_timeout(200)

    def inputs(self):
        """The input frames since the last call."""
        return self.page.evaluate("""() => { const out = window.__sent.filter(m => m.type === 'input').map(m => m.data);
            window.__sent = window.__sent.filter(m => m.type !== 'input'); return out; }""")

    def close(self):
        self.context.close()


def bar_at_bottom(label, p):
    s = p.state()
    want = s["top"] + s["height"]
    check(f"{label}: the key bar ends at the bottom of the visual viewport",
          abs(s["barBottom"] - want) <= 1.5 and s["barTop"] >= s["top"] - 0.5,
          f"bar {s['barTop']:.0f}..{s['barBottom']:.0f}, visual viewport {s['top']:.0f}..{want:.0f}")


def keyboard_and_offset(label, p):
    """The visual viewport shorter than the layout viewport, then also pushed down."""
    full = p.state()
    bar_at_bottom(f"{label}, at load", p)
    p.viewport_stub(height=round(full["height"] * 0.55))
    bar_at_bottom(f"{label}, keyboard open", p)
    check(f"{label}, keyboard open: the terminal has fewer rows", p.state()["rows"] < full["rows"], p.state()["rows"])
    p.viewport_stub(height=round(full["height"] * 0.55), offsetTop=round(full["height"] * 0.2))
    bar_at_bottom(f"{label}, keyboard open and offsetTop set", p)
    p.viewport_reset()
    bar_at_bottom(f"{label}, keyboard closed again", p)


def pinch_keeps_size(label, p):
    before = p.state()
    for factor in (1.25, 1.9):
        p.pinch(before["scale"] * factor)
        now = p.state()
        check(f"{label}: pinch zoom x{factor} really zooms", now["scale"] > before["scale"] * 1.2, now["scale"])
        new = now["sizes"][len(before["sizes"]):]
        check(f"{label}: pinch zoom x{factor} keeps rows and cols and the published height",
              (now["cols"], now["rows"]) == (before["cols"], before["rows"]) and now["vvHeight"] == before["vvHeight"]
              and all(s == [before["cols"], before["rows"]] for s in new),
              f"{before['cols']}x{before['rows']} {before['vvHeight']} -> {now['cols']}x{now['rows']} {now['vvHeight']} sent {new}")
    p.pinch(before["scale"])


def arrows(label, p):
    p.inputs()
    for d in ("left", "down", "up", "right"):
        p.tap(f"#keybar [data-key={d}]")
    got = p.inputs()
    check(f"{label}: the four arrows send their sequences on touch taps",
          got == ["\x1b[D", "\x1b[B", "\x1b[A", "\x1b[C"], repr(got))
    p.page.evaluate("new Promise(done => term.write('\\x1b[?1h', done))")     # application cursor keys
    for d in ("left", "down", "up", "right"):
        p.tap(f"#keybar [data-key={d}]")
    got = p.inputs()
    check(f"{label}: and in application cursor mode", got == ["\x1bOD", "\x1bOB", "\x1bOA", "\x1bOC"], repr(got))
    p.page.evaluate("new Promise(done => term.write('\\x1b[?1l', done))")


def keyboard_button(label, p):
    button = KEYBOARD
    info = p.page.evaluate("""s => { const b = document.querySelector(s);
        return b && { header: !!b.closest('.terminal-controls'), shown: b.offsetParent !== null,
                      icon: !!b.querySelector('svg'), title: b.title, aria: b.getAttribute('aria-label') }; }""", button)
    check(f"{label}: the header shows a keyboard button with an icon, title and aria-label",
          bool(info) and info["header"] and info["shown"] and info["icon"] and bool(info["title"]) and bool(info["aria"]), info)
    if not info or not info["shown"]:
        return
    # focus reporting on: a blur and a focus would otherwise each send a report to the program
    p.page.evaluate("new Promise(done => term.write('\\x1b[?1004h', done))")
    p.page.evaluate("""() => { window.__focus = [];
        for (const t of ['focus', 'blur']) term.textarea.addEventListener(t, () => window.__focus.push(t)); }""")
    for had_focus in (True, False):
        p.page.evaluate("f => f ? term.focus() : term.textarea.blur()", had_focus)
        p.tap("#keybar [data-mod=ctrl]")
        p.page.evaluate("window.__focus = []")
        p.inputs()
        p.tap(button)
        events = p.page.evaluate("window.__focus")
        state = "focused" if had_focus else "not focused"
        check(f"{label}: keyboard button, field {state}: blurs (if focused) and focuses the input field",
              events == (["blur", "focus"] if had_focus else ["focus"])
              and p.page.evaluate("document.activeElement === term.textarea"), events)
        got = p.inputs()
        check(f"{label}: keyboard button, field {state}: sends nothing", got == [], repr(got))
        check(f"{label}: keyboard button, field {state}: Ctrl stays armed",
              p.page.get_attribute("#keybar [data-mod=ctrl]", "aria-pressed") == "true")
        p.tap("#keybar [data-mod=ctrl]")
    p.inputs()
    p.page.evaluate("term.textarea.blur()")
    p.page.wait_for_timeout(100)
    got = p.inputs()
    check(f"{label}: focus reports from anything else still reach the program", got == ["\x1b[O"], repr(got))
    p.page.evaluate("new Promise(done => term.write('\\x1b[?1004l', done))")
    p.page.evaluate("term.focus()")


def unchanged_keybar(label, p, header_min_height, header_padding):
    """The values the stylesheet gave before touch scaling existed (touch screens have compact header buttons)."""
    bar = p.buttons("#keybar button")
    check(f"{label}: key bar buttons are 44px high with the usual text",
          len(bar) == 14 and all(abs(b["height"] - 44) < 0.5 and b["width"] >= 43.5 and b["fontSize"] == "14.4px"
                                 and b["minHeight"] == "44px" and b["padding"] == "0px 11.2px" for b in bar),
          [(b["name"], b["height"], b["fontSize"], b["padding"]) for b in bar][:4])
    style = p.page.evaluate("""() => { const s = getComputedStyle(document.getElementById('keybar'));
        return [s.gap, s.padding]; }""")
    check(f"{label}: key bar gap and padding unchanged", style == ["5.6px", "5.6px 8px"], style)
    header = p.buttons(".terminal-controls button:not(#keyboard-button)")
    check(f"{label}: header buttons have the expected metrics",
          len(header) == 3 and all(b["minHeight"] == header_min_height and b["padding"] == header_padding
                                   and b["fontSize"] == "16px" and b["icon"] == "16px" for b in header),
          [(b["minHeight"], b["padding"], b["fontSize"], b["icon"]) for b in header])


def header_inside(label, p):
    s = p.state()
    found = p.buttons(HEADER)
    check(f"{label}: every header control is inside the screen",
          len(found) >= 3 and all(b["left"] >= 0 and b["right"] <= s["width"] + 0.5 for b in found),
          [(b["name"], round(b["left"]), round(b["right"])) for b in found])


def narrow_screens(browser):
    """The keys used most, Esc to the right arrow, and the header controls fit on narrower phones."""
    phone = dict(device_scale_factor=2.625, is_mobile=True, has_touch=True)
    for width in (320, 360, 384, 412):
        p = Page(browser, desktop_site=True, user_agent=DESKTOP_UA, viewport={"width": width, "height": 800}, **phone)
        s = p.state()
        label = f"desktop site {width}px"
        keys = p.buttons("#keybar button")[:8]
        check(f"{label}: Esc to the right arrow are on screen without scrolling the bar",
              [b["name"] for b in keys][-1] == "right" and max(b["right"] for b in keys) <= s["width"] + 0.5,
              [(b["name"], round(b["right"])) for b in keys])
        low = 37 if width < 360 else 40
        small = [(b["name"], round(b["width"] * s["scale"], 1), round(b["height"] * s["scale"], 1)) for b in keys
                 if b["width"] * s["scale"] < low or b["height"] * s["scale"] < 40]
        check(f"{label}: those keys are at least {low}px wide and 40px high on screen", not small, small)
        header_inside(label, p)
        small = [(b["name"], round(min(b["width"], b["height"]) * s["scale"], 1)) for b in p.buttons(KEYBOARD)
                 if min(b["width"], b["height"]) * s["scale"] < 40]
        check(f"{label}: the keyboard button is at least 40px on screen", len(p.buttons(KEYBOARD)) == 1 and not small, small)
        p.close()
        p = Page(browser, user_agent=PHONE_UA, viewport={"width": width, "height": 800}, **phone)
        label = f"phone {width}px"
        header_inside(label, p)
        check(f"{label}: the keyboard button is shown", len(p.buttons(KEYBOARD)) == 1)
        p.tap("#keybar-toggle")
        check(f"{label}: and stays when the key bar is turned off",
              len(p.buttons("#keybar button")) == 0 and len(p.buttons(KEYBOARD)) == 1)
        p.close()


def zoom_out(p, rest):
    """Pinch back out in two steps and then all the way. Returns the sizes sent before the last step."""
    start = p.state()["scale"]
    count = len(p.state()["sizes"])
    for part in (0.6, 0.3):
        p.pinch(rest + (start - rest) * part)
    on_the_way = p.state()["sizes"][count:]
    p.pinch(rest)
    return on_the_way


def as_loaded(s):
    return (s["cols"], s["rows"], s["font"], s["vvHeight"])


def zoomed_window_change(browser, label, size_a, size_b, **kw):
    """Rotate or resize the window while pinch zoomed, then zoom out: the zoomed scale never counts as rest."""
    ref = Page(browser, viewport=size_b, **kw)
    want = ref.state()
    ref.close()
    p = Page(browser, viewport=size_a, **kw)
    p.pinch(p.state()["scale"] * 3)
    count = len(p.state()["sizes"])
    p.page.set_viewport_size(size_b)
    p.settle()
    s = p.state()
    label = f"{label}, window changed while zoomed"
    check(f"{label}: still zoomed (the case is real)", s["width"] < s["layoutWidth"] * 0.9, (s["width"], s["layoutWidth"]))
    check(f"{label}: the text size is the one of the new window", s["font"] == want["font"], (s["font"], want["font"]))
    changed = s["sizes"][count:]
    check(f"{label}: at most one resize for the window change", len(changed) <= 1, changed)
    on_the_way = zoom_out(p, want["scale"])
    check(f"{label}: no resize while zooming out", on_the_way == [], on_the_way)
    end = p.state()
    check(f"{label}: zoomed out it is as if loaded at this size", as_loaded(end) == as_loaded(want), (as_loaded(end), as_loaded(want)))
    check(f"{label}: no script errors", not p.errors, p.errors)
    p.close()


def zoomed_reload(browser, label, **kw):
    p = Page(browser, **kw)
    before = p.state()
    p.pinch(before["scale"] * 2.5)
    p.page.reload()
    p.page.wait_for_function("window.__sent.some(m => m.type === 'resize')")
    p.settle()
    s = p.state()
    label = f"{label}, reloaded while zoomed"
    check(f"{label}: still zoomed (the case is real)", s["width"] < s["layoutWidth"] * 0.9, (s["width"], s["layoutWidth"]))
    size = [before["cols"], before["rows"]]
    # (the first fit runs before the shell selector shows and may have a row or two more)
    check(f"{label}: text and terminal size as at rest",
          s["font"] == before["font"] and s["sizes"][-1] == size
          and all(c == size[0] and r >= size[1] for c, r in s["sizes"]), (s["font"], s["sizes"], before["font"], size))
    on_the_way = zoom_out(p, before["scale"])
    check(f"{label}: no new size while zooming out", all(x == size for x in on_the_way), on_the_way)
    end = p.state()
    check(f"{label}: zoomed out it is as before the reload", as_loaded(end) == as_loaded(before), (as_loaded(end), as_loaded(before)))
    p.close()


def unchosen_at_maximum(browser, **kw):
    """A+ at the largest size changes nothing, so it must not count as the user's choice."""
    ref = Page(browser, desktop_site=True, viewport={"width": 915, "height": 412}, **kw)
    want = ref.state()["font"]
    ref.close()
    p = Page(browser, desktop_site=True, viewport={"width": 412, "height": 915}, **kw)
    p.tap("#keybar [data-action=font-larger]")
    s = p.state()
    check("desktop site: A+ at the maximum stores nothing", s["font"] == 28 and s["stored"] is None, (s["font"], s["stored"]))
    p.page.set_viewport_size({"width": 915, "height": 412})
    p.settle()
    check("desktop site: after it the text size still follows a rotation", p.state()["font"] == want, (p.state()["font"], want))
    p.close()


def run(pw):
    browser = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"), args=OFFLINE_ARGS)
    phone = dict(viewport={"width": 412, "height": 915}, device_scale_factor=2.625, is_mobile=True, has_touch=True)

    # ---- phone at device width -------------------------------------------------------------------
    p = Page(browser, user_agent=PHONE_UA, **phone)
    s = p.state()
    check("phone: device-width layout at scale 1", s["layoutWidth"] == 412 and abs(s["scale"] - 1) < 0.01, s)
    check("phone: default text size is 14 and not stored", s["font"] == 14 and s["stored"] is None, (s["font"], s["stored"]))
    unchanged_keybar("phone", p, "44px", "12px")
    right = max(b["right"] for b in p.buttons("#keybar [data-key]"))
    check("phone: all arrows are on screen without scrolling the bar", right <= s["width"] + 0.5, right)
    keyboard_and_offset("phone", p)
    pinch_keeps_size("phone", p)
    arrows("phone", p)
    keyboard_button("phone", p)
    check("phone: no script errors", not p.errors, p.errors)
    p.close()

    # ---- phone in desktop-site mode --------------------------------------------------------------
    p = Page(browser, desktop_site=True, user_agent=DESKTOP_UA, **phone)
    s = p.state()
    resting = s["scale"]
    check("desktop site: 980px layout at a scale of about 0.42", 979 <= s["layoutWidth"] <= 981 and 0.40 < resting < 0.44, s)
    for label, selector, count in (("key bar", "#keybar button", 14), ("header", HEADER, 5)):
        found = p.buttons(selector)
        small = [(b["name"], round(min(b["width"], b["height"]) * resting, 1)) for b in found
                 if min(b["width"], b["height"]) * resting < 40]
        check(f"desktop site: every {label} control is at least 40px on screen", len(found) == count and not small,
              f"{len(found)} controls, too small: {small}")
    on_screen = p.buttons("#keybar-toggle, .terminal-controls button")
    check("desktop site: the header controls are inside the screen",
          all(b["left"] >= 0 and b["right"] <= s["width"] + 0.5 for b in on_screen),
          [(b["name"], round(b["right"])) for b in on_screen])
    right = max(b["right"] for b in p.buttons("#keybar [data-key]"))
    check("desktop site: all arrows are on screen without scrolling the bar", right <= s["width"] + 0.5, right)
    check("desktop site: the key bar scrolls sideways", p.page.evaluate("""() => { const k = document.getElementById('keybar');
        return k.scrollWidth > k.clientWidth && getComputedStyle(k).overflowX === 'auto'; }"""))
    check("desktop site: default text is larger (the maximum, 28) and not stored",
          s["font"] == 28 and s["stored"] is None, (s["font"], s["stored"]))
    check("desktop site: the server was told the size that is shown", s["sizes"][-1] == [s["cols"], s["rows"]],
          (s["sizes"][-1], s["cols"], s["rows"]))
    action = p.page.evaluate("getComputedStyle(term.textarea).touchAction")
    check("desktop site: the input field takes no pinch, so Android does not zoom to it on focus",
          action == "pan-x pan-y", action)
    keyboard_and_offset("desktop site", p)
    pinch_keeps_size("desktop site", p)
    arrows("desktop site", p)
    keyboard_button("desktop site", p)

    # rotation changes the resting scale; it must not be taken for a pinch
    p.page.set_viewport_size({"width": 915, "height": 412})
    p.settle()
    land = p.state()
    check("desktop site, landscape: the resting scale is higher", land["scale"] > resting * 1.5, land["scale"])
    bar_at_bottom("desktop site, landscape", p)
    pinch_keeps_size("desktop site, landscape", p)
    small = [(b["name"], round(b["height"] * land["scale"], 1)) for b in p.buttons("#keybar button")
             if b["height"] * land["scale"] < 40]
    check("desktop site, landscape: key bar buttons are at least 40px on screen", not small, small)
    p.page.set_viewport_size({"width": 412, "height": 915})
    p.settle()
    back = p.state()
    bar_at_bottom("desktop site, portrait again", p)
    check("desktop site, portrait again: same text size and terminal size",
          (back["font"], back["cols"], back["rows"]) == (s["font"], s["cols"], s["rows"]),
          (back["font"], back["cols"], back["rows"]))

    # the size the user picks wins from then on
    p.tap("#keybar [data-action=font-smaller]")
    t = p.state()
    check("desktop site: A- steps down from the large default and stores the choice",
          t["font"] == 27 and t["stored"] == "27", (t["font"], t["stored"]))
    p.page.set_viewport_size({"width": 915, "height": 412})
    p.settle()
    check("desktop site: a later rotation keeps the chosen size", p.state()["font"] == 27, p.state()["font"])
    check("desktop site: no script errors", not p.errors, p.errors)
    p.close()

    p = Page(browser, desktop_site=True, stored=19, user_agent=DESKTOP_UA, **phone)
    check("desktop site: a stored text size is used as it is", p.state()["font"] == 19, p.state()["font"])
    p.close()

    # ---- desktop with a mouse --------------------------------------------------------------------
    p = Page(browser, user_agent=DESKTOP_UA, viewport={"width": 1280, "height": 800})
    s = p.state()
    check("mouse desktop: default text size is 14, key bar hidden",
          s["font"] == 14 and not p.page.evaluate("document.body.classList.contains('keybar-on')"), s["font"])
    check("mouse desktop: no keyboard button", len(p.buttons(KEYBOARD)) == 0)
    header = p.buttons(".terminal-controls button")
    check("mouse desktop: header buttons have no touch minimum",
          len(header) == 3 and all(b["height"] < 44 for b in header), [b["height"] for b in header])
    p.page.click("#keybar-toggle")
    p.settle()
    unchanged_keybar("mouse desktop", p, "auto", "12px 24px")
    bar_at_bottom("mouse desktop", p)
    p.inputs()
    for d in ("left", "down", "up", "right"):
        p.page.click(f"#keybar [data-key={d}]")
    got = p.inputs()
    check("mouse desktop: the four arrows send their sequences", got == ["\x1b[D", "\x1b[B", "\x1b[A", "\x1b[C"], repr(got))
    check("mouse desktop: no script errors", not p.errors, p.errors)
    p.close()

    # ---- narrow phones, zoom combined with a window change or a reload -----------------------------
    narrow_screens(browser)
    portrait, landscape = {"width": 412, "height": 915}, {"width": 915, "height": 412}
    touch = dict(device_scale_factor=2.625, is_mobile=True, has_touch=True)
    zoomed_window_change(browser, "phone", portrait, landscape, user_agent=PHONE_UA, **touch)
    zoomed_window_change(browser, "desktop site", portrait, landscape, desktop_site=True, user_agent=DESKTOP_UA, **touch)
    zoomed_window_change(browser, "mouse desktop", {"width": 1280, "height": 800}, {"width": 1000, "height": 800},
                         user_agent=DESKTOP_UA)
    zoomed_reload(browser, "phone", user_agent=PHONE_UA, **phone)
    zoomed_reload(browser, "desktop site", desktop_site=True, user_agent=DESKTOP_UA, **phone)
    unchosen_at_maximum(browser, user_agent=DESKTOP_UA, **touch)
    browser.close()


def main():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        skip("Playwright is not importable here")
        return
    if not Path(os.environ.get("CHROMIUM", "/usr/bin/chromium")).exists():
        skip("no Chromium")
        return
    with sync_playwright() as pw:
        run(pw)
    if failures:
        print(f"\ntest_keybar_browser: {len(failures)} FAILED")
        sys.exit(1)
    print("\ntest_keybar_browser: all checks passed")


if __name__ == "__main__":
    main()
