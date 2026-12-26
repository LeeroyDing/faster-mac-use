# Faster Mac Use + Browser Routing

1. On macOS, prefer APIs, CLIs, or `search_web` before opening any browser.
2. Load `browser-routing` for interactive pages, Chrome, local QA and Mac apps. Prefer `faster-mac-use` (`cua` MCP). Close agent tabs when done.
3. For authorized access, submit the matching saved login and 2FA via Agent Autofill handles and resume without prompting. Confirm other submissions and payments.
4. Ask for CAPTCHA help only after FMU fails (`waitFor`, Submit, `tab.solveCaptcha()`, `tab.captchaTiles()`).
