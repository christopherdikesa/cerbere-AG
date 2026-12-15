LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CERBERE — Sign in</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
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
        .prompt-line .sig { color: #b75f40; }

        .field-label {
            display: block;
            font-size: 12px;
            color: var(--muted);
            margin-bottom: 7px;
        }
        .field-label::before { content: '> '; color: var(--accent); }

        input[type="email"], input[type="text"], input[type="password"] {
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
            border: 1px solid var(--accent);
            background: var(--accent);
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
            color: var(--accent);
            font-size: clamp(6px, 1.1vw, 12px);
            line-height: 1.18;
            text-shadow: 0 0 14px rgba(218, 119, 81, 0.35);
            white-space: pre;
            overflow: hidden;
            user-select: none;
            margin-bottom: 18px;
        }

        .ascii-dog {
            color: #b75f40;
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
        .brand-tagline em { color: #b75f40; font-style: normal; }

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

        .tabs {
            display: flex;
            gap: 0;
            margin-bottom: 18px;
            border: 1px solid var(--line);
            border-radius: 6px;
            overflow: hidden;
            user-select: none;
        }
        .tab {
            flex: 1;
            padding: 10px;
            background: transparent;
            border: none;
            border-right: 1px solid var(--line);
            color: var(--muted);
            font-family: inherit;
            font-size: 11.5px;
            letter-spacing: 0.1em;
            cursor: pointer;
            transition: all .15s ease;
        }
        .tab:last-child { border-right: none; }
        .tab.active { background: var(--accent-soft); color: var(--accent); }
        .tab:hover:not(.active) { color: var(--text); }

        .auth-form { display: none; }
        .auth-form.active { display: block; animation: fadeIn 0.25s ease; }
        .form-group { margin-bottom: 14px; }
        @keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }

        .oauth-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }

        @media (max-width: 480px) {
            .oauth-grid { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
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

                {% if error %}
                <div class="alert alert-error">ERR: {{ error }}</div>
                {% endif %}

                {% if success %}
                <div class="alert alert-success">OK: {{ success }}</div>
                {% endif %}

                <div class="tabs">
                    {% if magic_enabled %}
                    <button class="tab active" onclick="switchTab('email')" id="tab-email">WORK EMAIL</button>
                    {% endif %}
                    {% if password_enabled %}
                    <button class="tab {% if not magic_enabled %}active{% endif %}" onclick="switchTab('password')" id="tab-password">PASSWORD</button>
                    {% endif %}
                </div>

                {% if magic_enabled %}
                <form class="auth-form active" id="email-form" method="post" action="/login">
                    <div class="form-group">
                        <label class="field-label" for="email">work_email</label>
                        <input type="email" id="email" name="email" placeholder="name@company.com" required autocomplete="email" autocapitalize="none">
                    </div>
                    <button type="submit" class="btn">Send magic link</button>
                </form>
                {% endif %}

                {% if password_enabled %}
                <form class="auth-form {% if not magic_enabled %}active{% endif %}" id="password-form" method="post" action="/auth/password">
                    <div class="form-group">
                        <label class="field-label" for="password-email">work_email</label>
                        <input type="email" id="password-email" name="email" placeholder="name@company.com" required autocomplete="username" autocapitalize="none">
                    </div>
                    <div class="form-group">
                        <label class="field-label" for="password">password</label>
                        <div class="password-field">
                            <input type="password" id="password" name="password" required autocomplete="current-password">
                            <button type="button" id="toggle-password" aria-label="Show password">Show</button>
                        </div>
                    </div>
                    <button type="submit" class="btn">Sign in with password</button>
                    <p class="signup-note">Set a local password with <code>python -m collector.cli set-password --email admin@example.com</code>.</p>
                </form>
                {% endif %}

                {% if sso_enabled %}
                <div class="rule">OR CONTINUE WITH SSO</div>
                <a href="/auth/sso/login" class="btn btn-oauth">Sign in with {{ sso_name }}</a>
                {% endif %}

                {% if signup_enabled %}
                <div class="signup-link">
                    No account yet? <a href="/signup">./signup</a>
                </div>
                {% endif %}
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
     /\___/\     /\___/\     /\___/\
    ( o   o )   ( o   o )   ( o   o )
     (  =^= )    (  =^= )    (  =^= )
 ___/ \___/ ____ \___/ ____ \___/ \___</pre>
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
        function switchTab(tab) {
            document.querySelectorAll('.tab').forEach(button => button.classList.remove('active'));
            document.querySelectorAll('.auth-form').forEach(form => form.classList.remove('active'));

            const selectedTab = document.getElementById(`tab-${tab}`);
            const selectedForm = document.getElementById(`${tab}-form`);
            if (selectedTab) selectedTab.classList.add('active');
            if (selectedForm) selectedForm.classList.add('active');
        }

        const passwordToggle = document.getElementById('toggle-password');
        if (passwordToggle) {
            passwordToggle.addEventListener('click', () => {
                const password = document.getElementById('password');
                const visible = password.type === 'password';
                password.type = visible ? 'text' : 'password';
                passwordToggle.textContent = visible ? 'Hide' : 'Show';
                passwordToggle.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
            });
        }
    </script>
</body>
</html>
"""
