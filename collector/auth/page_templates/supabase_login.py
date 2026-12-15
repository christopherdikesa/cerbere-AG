SUPABASE_LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CERBERE — Sign in</title>
    <link rel="icon" type="image/svg+xml" href="/logo.svg">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"></script>
    <!-- Google Tag Manager -->
<script>(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':
new Date().getTime(),event:'gtm.js'});var f=d.getElementsByTagName(s)[0],
j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;j.src=
'https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);
})(window,document,'script','dataLayer','GTM-MK76ZMD6');</script>
<!-- End Google Tag Manager -->
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }

        :root {
            --bg: #121110;
            --panel: #171512;
            --panel-2: #1c1915;
            --accent: #da7751;
            --accent-soft: rgba(218, 119, 81, 0.12);
            --accent-line: rgba(218, 119, 81, 0.30);
            --text: #ece6db;
            --muted: #8f8579;
            --faint: #5c554c;
            --error: #d96a6a;
            --line: rgba(236, 230, 219, 0.09);
        }

        body {
            font-family: 'JetBrains Mono', 'Courier New', monospace;
            background: var(--bg);
            color: var(--text);
            min-height: 100vh;
            -webkit-font-smoothing: antialiased;
        }

        .shell {
            display: grid;
            grid-template-columns: minmax(420px, 500px) 1fr;
            min-height: 100vh;
        }

        /* GAUCHE — formulaire */
        .pane-form {
            display: flex;
            flex-direction: column;
            justify-content: center;
            padding: 48px 52px;
            background: var(--panel);
            border-right: 1px solid var(--line);
        }

        .form-inner { width: 100%; max-width: 380px; margin: 0 auto; }

        .brand-mini {
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 42px;
        }
        .brand-mini img { width: 26px; height: 26px; border-radius: 5px; }
        .brand-mini span {
            font-size: 13px;
            font-weight: 700;
            letter-spacing: 0.22em;
            color: var(--text);
        }

        .welcome h1 {
            font-size: 22px;
            font-weight: 700;
            margin-bottom: 8px;
        }
        .welcome p {
            font-size: 13px;
            color: var(--muted);
            line-height: 1.6;
            margin-bottom: 30px;
        }

        .prompt-line {
            font-size: 12px;
            color: var(--faint);
            margin-bottom: 18px;
        }
        .prompt-line .sig { color: var(--accent); }

        .field-label {
            display: block;
            font-size: 12px;
            color: var(--muted);
            margin-bottom: 7px;
        }
        .field-label::before { content: '> '; color: #b75f40; }

        input[type="email"], input[type="text"] {
            width: 100%;
            padding: 12px 14px;
            background: var(--bg);
            border: 1px solid var(--line);
            color: var(--text);
            font-family: inherit;
            font-size: 13.5px;
            outline: none;
            border-radius: 6px;
            caret-color: var(--accent);
            transition: border-color .15s ease, box-shadow .15s ease;
        }
        input:focus {
            border-color: var(--accent-line);
            box-shadow: 0 0 0 3px var(--accent-soft);
        }
        input::placeholder { color: var(--faint); }

        .btn {
            width: 100%;
            padding: 12px;
            font-family: inherit;
            font-size: 12.5px;
            font-weight: 700;
            letter-spacing: 0.1em;
            text-transform: uppercase;
            cursor: pointer;
            border-radius: 6px;
            border: 1px solid #da7753;
            background: #b75f40;
            color: #1a120c;
            transition: all .15s ease;
            margin-top: 14px;
        }
        .btn:hover:not(:disabled) { filter: brightness(1.08); }
        .btn:active:not(:disabled) { transform: translateY(1px); }
        .btn:disabled { opacity: 0.5; cursor: default; }

        .rule {
            display: flex;
            align-items: center;
            gap: 14px;
            margin: 22px 0;
            color: var(--faint);
            font-size: 10.5px;
            letter-spacing: 0.22em;
            user-select: none;
        }
        .rule::before, .rule::after {
            content: '';
            flex: 1;
            height: 1px;
            background: var(--line);
        }

        .oauth-row { display: flex; flex-direction: column; gap: 10px; }

        .btn-oauth {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 10px;
            background: transparent;
            color: var(--text);
            border: 1px solid var(--line);
            margin-top: 0;
        }
        .btn-oauth:hover:not(:disabled) {
            border-color: var(--accent-line);
            background: var(--accent-soft);
            color: var(--text);
            filter: none;
        }
        .btn-oauth svg { width: 15px; height: 15px; flex-shrink: 0; }

        .signup-note {
            margin-top: 26px;
            padding-top: 20px;
            border-top: 1px solid var(--line);
            font-size: 11.5px;
            color: var(--faint);
            line-height: 1.7;
        }
        .signup-note strong { color: var(--muted); }

        .signup-link {
            margin-top: 20px;
            font-size: 12px;
            color: var(--muted);
        }
        .signup-link a { color: var(--accent); text-decoration: none; }
        .signup-link a:hover { text-decoration: underline; }

        .alert {
            padding: 11px 14px;
            font-size: 12.5px;
            line-height: 1.6;
            margin-bottom: 18px;
            border-radius: 6px;
            font-family: inherit;
        }
        .alert-error {
            border: 1px solid rgba(217, 106, 106, 0.4);
            background: rgba(217, 106, 106, 0.08);
            color: var(--error);
        }
        .alert-success {
            border: 1px solid var(--accent-line);
            background: var(--accent-soft);
            color: var(--accent);
        }

        /* DROITE — marque */
        .pane-brand {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 48px;
            background: var(--panel-2);
            text-align: center;
            position: relative;
            overflow: hidden;
        }

        .pane-brand::before {
            content: '';
            position: absolute;
            inset: 0;
            background: radial-gradient(
                ellipse 60% 45% at 50% 40%,
                rgba(218, 119, 81, 0.07),
                transparent 70%
            );
            pointer-events: none;
        }

        .brand-stack { position: relative; z-index: 1; }

        .brand-logo {
            width: 96px;
            height: 96px;
            border-radius: 16px;
            margin-bottom: 30px;
            box-shadow: 0 8px 40px rgba(218, 119, 81, 0.18);
        }

        .ascii-banner {
            color: #b75f40;
            font-size: clamp(6px, 1.1vw, 12px);
            line-height: 1.18;
            text-shadow: 0 0 14px rgba(218, 119, 81, 0.35);
            white-space: pre;
            overflow: hidden;
            user-select: none;
            margin-bottom: 18px;
        }

        .ascii-dog {
            color: var(--accent);
            opacity: 0.75;
            font-size: clamp(5px, 0.95vw, 10.5px);
            line-height: 1.25;
            white-space: pre;
            overflow: hidden;
            user-select: none;
            margin-bottom: 26px;
        }

        .brand-tagline {
            font-size: 13px;
            color: var(--muted);
            letter-spacing: 0.06em;
            line-height: 1.7;
        }
        .brand-tagline em { color: var(--accent); font-style: normal; }

        .brand-specs {
            margin-top: 28px;
            display: flex;
            gap: 8px;
            flex-wrap: wrap;
            justify-content: center;
        }
        .spec {
            font-size: 10.5px;
            letter-spacing: 0.08em;
            color: var(--faint);
            border: 1px solid var(--line);
            padding: 5px 10px;
            border-radius: 4px;
        }

        @media (max-width: 900px) {
            .shell { grid-template-columns: 1fr; }
            .pane-brand { display: none; }
            .pane-form { border-right: none; padding: 40px 24px; }
        }
    
        /* Fine grain texture: decorative only, with no external asset or request. */
        body::after {
            content: "";
            position: fixed;
            inset: 0;
            z-index: 999;
            pointer-events: none;
            opacity: 0.035;
            background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 180 180' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.85' numOctaves='3' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='.55'/%3E%3C/svg%3E");
        }

    </style>
</head>
<body>
<!-- Google Tag Manager (noscript) -->
<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-MK76ZMD6"
height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>
<!-- End Google Tag Manager (noscript) -->
    <div class="shell">
        <section class="pane-form">
            <div class="form-inner">
                <div class="brand-mini">
                    <img src="/static/logo.svg" alt="Cerbere">
                    <span>CERBERE</span>
                </div>

                <div class="welcome">
                    <h1>Sign in</h1>
                    <p>Access your runtime security console.</p>
                </div>

                <div class="prompt-line"><span class="sig">cerbere@gate</span>:~$ auth --identity human</div>

                <div id="alert-box"></div>

                <form id="otp-form">
                    <label class="field-label" for="email">work_email</label>
                    <input type="email" id="email" placeholder="you@company.com" required autocomplete="email">
                    <button type="submit" class="btn" id="otp-btn">Send magic link</button>
                </form>

                <div class="rule">OR CONTINUE WITH</div>

                <div class="oauth-row">
                    <button class="btn btn-oauth" id="btn-google">
                        <svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
                            <path d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" fill="#4285F4"/>
                            <path d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" fill="#34A853"/>
                            <path d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" fill="#FBBC05"/>
                            <path d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" fill="#EA4335"/>
                        </svg>
                        Continue with Google
                    </button>
                    <button class="btn btn-oauth" id="btn-github">
                        <svg viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg">
                            <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z"/>
                        </svg>
                        Continue with GitHub
                    </button>
                </div>

                <p class="signup-note">
                    <strong>No sign-up needed</strong> — enter your email or use Google / GitHub
                    and Cerbere provisions your workspace automatically.
                </p>
            </div>
        </section>
        <section class="pane-brand">
            <div class="brand-stack">
                <img src="/static/logo.svg" alt="Cerbere" class="brand-logo">
<pre class="ascii-banner">
 ██████╗███████╗██████╗ ██████╗ ███████╗██████╗ ███████╗
██╔════╝██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗██╔════╝
██║     █████╗  ██████╔╝██████╔╝█████╗  ██████╔╝█████╗
██║     ██╔══╝  ██╔══██╗██╔══██╗██╔══╝  ██╔══██╗██╔══╝
╚██████╗███████╗██║  ██║██████╔╝███████╗██║  ██║███████╗
 ╚═════╝╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝</pre>
<pre class="ascii-dog">
     /\\___/\\     /\\___/\\     /\\___/\\
    ( o   o )   ( o   o )   ( o   o )
     (  =^= )    (  =^= )    (  =^= )
 ___/ \\___/ ____ \\___/ ____ \\___/ \\___</pre>
                <p class="brand-tagline">
                    The <em>Three-Headed Guardian</em> of AI agents.<br>
                    Runtime security, observability and audit for your stack.
                </p>
                <div class="brand-specs">
                    <span class="spec">runtime security</span>
                    <span class="spec">observability</span>
                    <span class="spec">rbac + audit</span>
                    <span class="spec">sub-ms checks</span>
                </div>
            </div>
        </section>
    </div>

    <script>
        const supabaseClient = window.supabase.createClient(
            "{{ supabase_url }}",
            "{{ supabase_anon_key }}"
        );

        function showAlert(msg, kind) {
            const box = document.getElementById("alert-box");
            if (box) box.innerHTML = `<div class="alert alert-${kind}">${msg}</div>`;
        }

        const otpForm = document.getElementById("otp-form");
        if (otpForm) {
            otpForm.addEventListener("submit", async (e) => {
                e.preventDefault();
                const email = document.getElementById("email").value.trim();
                const btn = document.getElementById("otp-btn");
                btn.disabled = true;
                btn.textContent = "Sending...";

                const { error } = await supabaseClient.auth.signInWithOtp({
                    email,
                    options: { emailRedirectTo: window.location.origin + "/login" }
                });

                btn.disabled = false;
                btn.textContent = "Send magic link";

                if (error) {
                    showAlert(error.message, "error");
                } else {
                    showAlert("Check your inbox — your secure sign-in link is on its way.", "success");
                }
            });
        }

        const btnGoogle = document.getElementById("btn-google");
        if (btnGoogle) {
            btnGoogle.addEventListener("click", () => {
                supabaseClient.auth.signInWithOAuth({
                    provider: "google",
                    options: { redirectTo: window.location.origin + "/login" }
                });
            });
        }

        const btnGithub = document.getElementById("btn-github");
        if (btnGithub) {
            btnGithub.addEventListener("click", () => {
                supabaseClient.auth.signInWithOAuth({
                    provider: "github",
                    options: { redirectTo: window.location.origin + "/login" }
                });
            });
        }

        async function handleMagicLinkReturn() {
            await new Promise(resolve => setTimeout(resolve, 150));
            const { data: { session } } = await supabaseClient.auth.getSession();

            if (session && session.access_token) {
                showAlert("Signing you in...", "success");

                try {
                    const resp = await fetch("/api/auth/supabase-session", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        credentials: "include",
                        body: JSON.stringify({ access_token: session.access_token })
                    });

                    if (resp.ok) {
                        window.location.href = "/";
                    } else {
                        const body = await resp.json().catch(() => ({}));
                        showAlert(body.error || "Sign-in failed.", "error");
                        window.history.replaceState({}, document.title, "/login");
                    }
                } catch (err) {
                    showAlert("Network error during sign-in.", "error");
                    window.history.replaceState({}, document.title, "/login");
                }
            }
        }

        handleMagicLinkReturn();

        supabaseClient.auth.onAuthStateChange((event, session) => {
            if (event === 'SIGNED_IN' && session) {
                handleMagicLinkReturn();
            }
        });
    </script>
</body>
</html>
"""
