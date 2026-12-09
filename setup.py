"""Interactive setup wizard for Open Relay Portal.

Usage: python server.py setup
"""

import getpass
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

# Project root directory (where this file lives)
PROJECT_DIR = Path(__file__).parent.resolve()


def run_setup_wizard() -> None:
    """Main entry point for the interactive setup wizard."""
    _print_banner()

    env_path = PROJECT_DIR / ".env"
    existing_config = _load_existing_env(env_path) if env_path.exists() else {}

    if existing_config:
        print("Existing configuration detected (.env file found).\n")
        choice = _prompt_choice(
            "What would you like to do?",
            ["Reconfigure (update existing settings)", "Fresh setup (replace everything)"],
        )
        if choice == 2:
            existing_config = {}
            print()
    else:
        print("No existing configuration found. Starting fresh setup.\n")

    config = {}

    # --- Step 1: Hostname ---
    print("=" * 50)
    print("STEP 1: Server Hostname")
    print("=" * 50)
    default_hostname = existing_config.get("HOSTNAME", "localhost")
    hostname = _prompt_input("Enter your hostname/domain", default_hostname)
    config["HOSTNAME"] = hostname

    # Stream hostname (separate RTMPS ingress hostname, bypasses CDN)
    default_stream_host = existing_config.get("STREAM_HOSTNAME", "")
    if default_stream_host and default_stream_host != hostname:
        print(f"\n  Stream hostname (for RTMPS ingress): {default_stream_host}")
        keep_stream = _prompt_yes_no("Keep separate stream hostname?", default_yes=True)
        if keep_stream:
            config["STREAM_HOSTNAME"] = default_stream_host
        else:
            config["STREAM_HOSTNAME"] = hostname
    else:
        print("\n  (Stream hostname defaults to same as server hostname)")
        print("  Set a separate STREAM_HOSTNAME in .env if RTMPS ingress")
        print("  should bypass a CDN like Cloudflare.")

    # --- Step 2: Port ---
    print()
    print("=" * 50)
    print("STEP 2: Server Port")
    print("=" * 50)
    default_port = existing_config.get("PORT", "443")
    port = _prompt_input("Enter the HTTPS port", default_port)
    try:
        port_int = int(port)
        if port_int < 1 or port_int > 65535:
            raise ValueError
    except ValueError:
        print("  Invalid port, using 443.")
        port = "443"
    config["HOST"] = existing_config.get("HOST", "0.0.0.0")
    config["PORT"] = port

    # Check if port is available
    if not _check_port_available(int(port)):
        print(f"\n  WARNING: Port {port} is already in use.")
        print("  This is normal if Portal is already running.")
        print("  The service will be restarted after setup completes.\n")

    # --- Step 3: TLS Certificate ---
    print()
    print("=" * 50)
    print("STEP 3: TLS Certificate")
    print("=" * 50)
    print("Portal requires a TLS certificate to serve HTTPS.")
    print("Without a valid certificate, the server will not start")
    print("and browsers will show 'page took too long to respond'.\n")

    _setup_certificate_step(config, existing_config, hostname)

    # --- Step 4: JWT Secret ---
    print()
    print("=" * 50)
    print("STEP 4: Security")
    print("=" * 50)
    existing_secret = existing_config.get("JWT_SECRET", "")
    if existing_secret and existing_secret != "change_me_to_a_random_64_char_hex_string":
        print("  Existing JWT secret found.")
        keep = _prompt_yes_no("Keep existing JWT secret?", default_yes=True)
        if keep:
            config["JWT_SECRET"] = existing_secret
        else:
            config["JWT_SECRET"] = secrets.token_hex(32)
            print("  New JWT secret generated.")
    else:
        config["JWT_SECRET"] = secrets.token_hex(32)
        print("  JWT secret auto-generated (64-char hex).")

    # --- Database path ---
    default_db = existing_config.get("DATABASE_PATH", str(PROJECT_DIR / "portal.db"))
    config["DATABASE_PATH"] = default_db

    # --- Step 5: Game Servers (optional) ---
    print()
    print("=" * 50)
    print("STEP 5: Game Servers (optional)")
    print("=" * 50)
    _setup_gameservers(existing_config, config)

    # Carry over ALL existing settings not already set by the wizard
    # This preserves any custom env vars the user added manually
    for key, value in existing_config.items():
        if key not in config:
            config[key] = value

    # --- Step 6: Write .env ---
    print()
    print("=" * 50)
    print("STEP 6: Writing Configuration")
    print("=" * 50)
    _write_env(env_path, config)
    print(f"  Configuration written to: {env_path}")

    # --- Step 7: Virtual Environment & Dependencies ---
    print()
    print("=" * 50)
    print("STEP 7: Dependencies")
    print("=" * 50)
    venv_python = _setup_venv_and_deps()

    # --- Step 8: MediaMTX (streaming) ---
    print()
    print("=" * 50)
    print("STEP 8: MediaMTX (Streaming Server)")
    print("=" * 50)
    _setup_mediamtx()

    # --- Step 9: SSH Hardening (optional) ---
    print()
    print("=" * 50)
    print("STEP 9: SSH Hardening (optional)")
    print("=" * 50)
    _setup_fail2ban()

    # --- Step 10: Web Browser on the server (optional) ---
    print()
    print("=" * 50)
    print("STEP 10: Web Browser on the Server (optional)")
    print("=" * 50)
    _setup_rbrowser()

    # --- Step 11: Admin User ---
    print()
    print("=" * 50)
    print("STEP 11: Admin User")
    print("=" * 50)
    _setup_admin_user(venv_python)

    # --- Step 12: Systemd Service ---
    print()
    print("=" * 50)
    print("STEP 12: Systemd Service")
    print("=" * 50)
    _setup_systemd(venv_python)

    # --- Step 13: Verify Configuration ---
    print()
    print("=" * 50)
    print("STEP 13: Verification")
    print("=" * 50)
    _verify_setup(config)

    # --- Summary ---
    _print_summary(config, venv_python)


def _print_banner() -> None:
    """Print the setup wizard banner."""
    print()
    print("=" * 50)
    print("  Open Relay Portal - Setup Wizard")
    print("=" * 50)
    print()
    print("This wizard will guide you through the initial")
    print("configuration of Open Relay Portal.")
    print()


def _prompt_input(prompt: str, default: str = "") -> str:
    """Prompt for text input with optional default."""
    if default:
        result = input(f"  {prompt} [{default}]: ").strip()
        return result if result else default
    else:
        while True:
            result = input(f"  {prompt}: ").strip()
            if result:
                return result
            print("  (Value required)")


def _prompt_choice(prompt: str, options: list[str]) -> int:
    """Prompt user to select from numbered options. Returns 1-based index."""
    print(f"  {prompt}\n")
    for i, opt in enumerate(options, 1):
        print(f"    {i}) {opt}")
    print()

    while True:
        try:
            choice = int(input(f"  Enter choice [1-{len(options)}]: "))
            if 1 <= choice <= len(options):
                return choice
        except (ValueError, EOFError):
            pass
        print(f"  Please enter a number between 1 and {len(options)}.")


def _prompt_yes_no(prompt: str, default_yes: bool = True) -> bool:
    """Prompt for yes/no answer."""
    suffix = "[Y/n]" if default_yes else "[y/N]"
    result = input(f"  {prompt} {suffix}: ").strip().lower()
    if not result:
        return default_yes
    return result in ("y", "yes")


def _load_existing_env(env_path: Path) -> dict:
    """Load existing .env file as a dict."""
    config = {}
    for line in env_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            config[key.strip()] = value.strip()
    return config


def _check_port_available(port: int) -> bool:
    """Check if a TCP port is available to bind."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            s.bind(("0.0.0.0", port))
            return True
    except OSError:
        return False


def _setup_certificate_step(config: dict, existing_config: dict, hostname: str) -> None:
    """Step 3 of the wizard: keep, generate or ask for the TLS certificate; sets SSL_CERT, SSL_KEY and CERT_METHOD
    in config. Nothing is kept or accepted that this server's TLS library cannot use as its main certificate."""
    # Check for existing valid certs
    existing_cert = existing_config.get("SSL_CERT", "")
    existing_key = existing_config.get("SSL_KEY", "")
    if existing_cert and existing_key and Path(existing_cert).exists() and Path(existing_key).exists():
        print(f"  Existing certificate: {existing_cert}")
        cert_info = _get_cert_summary(existing_cert)
        if cert_info:
            print(f"  {cert_info}")
        loads, why = _can_load_pair(existing_cert, existing_key)
        if loads:
            keep_cert = _prompt_yes_no("Keep existing certificate?", default_yes=True)
        else:
            print(f"  This certificate cannot be used by this server: {why}")
            print("  Keeping it would stop the server from starting. Choose another certificate below.\n")
            keep_cert = False
        if keep_cert:
            config["SSL_CERT"] = existing_cert
            config["SSL_KEY"] = existing_key
            config["CERT_METHOD"] = existing_config.get("CERT_METHOD", "custom")
            if existing_config.get("CERT_EMAIL"):
                config["CERT_EMAIL"] = existing_config["CERT_EMAIL"]
        else:
            cert_path, key_path, cert_method = _setup_ssl(hostname, existing_config)
            config["SSL_CERT"] = cert_path
            config["SSL_KEY"] = key_path
            config["CERT_METHOD"] = cert_method
    else:
        if existing_cert and not Path(existing_cert).exists():
            print(f"  WARNING: Configured certificate not found: {existing_cert}")
            print("  This is why the server fails to start.\n")

        # On fresh install, auto-generate self-signed cert to ensure server starts
        is_fresh = not existing_config
        if is_fresh:
            print("  Auto-generating self-signed certificate for initial setup...")
            print("  (You can switch to Let's Encrypt or custom cert later)\n")
            cert_path, key_path, cert_method = _auto_generate_selfsigned(hostname)
            if cert_path:
                config["SSL_CERT"] = cert_path
                config["SSL_KEY"] = key_path
                config["CERT_METHOD"] = cert_method
                # Offer to upgrade
                upgrade = _prompt_yes_no(
                    "Would you like to configure a different certificate instead?",
                    default_yes=False,
                )
                if upgrade:
                    cert_path, key_path, cert_method = _setup_ssl(hostname, existing_config)
                    config["SSL_CERT"] = cert_path
                    config["SSL_KEY"] = key_path
                    config["CERT_METHOD"] = cert_method
            else:
                # Auto-gen failed, fall through to interactive
                cert_path, key_path, cert_method = _setup_ssl(hostname, existing_config)
                config["SSL_CERT"] = cert_path
                config["SSL_KEY"] = key_path
                config["CERT_METHOD"] = cert_method
        else:
            cert_path, key_path, cert_method = _setup_ssl(hostname, existing_config)
            config["SSL_CERT"] = cert_path
            config["SSL_KEY"] = key_path
            config["CERT_METHOD"] = cert_method


def _can_load_pair(cert_path: str, key_path: str) -> tuple[bool, str]:
    """May this pair be the server's certificate? Uses cert_manager.check_installable (the one rule every install
    path shares: this Python's TLS library loads it, chain size, no ML-DSA or Ed25519 as the main certificate).
    Without the cryptography library only the load itself can be tested with the ssl module. Returns (ok, reason)."""
    try:
        import cert_manager
    except ImportError:
        import ssl

        def _no_passphrase():
            raise ValueError("the private key is protected by a passphrase")
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert_path, key_path, password=_no_passphrase)
            return True, ""
        except Exception as e:
            return False, f"{type(e).__name__}: {e}"
    try:
        cert_manager.check_installable(cert_path, key_path)
        return True, ""
    except cert_manager.CertRefused as e:
        return False, e.reason
    except Exception as e:      # fail closed
        return False, f"could not check the certificate ({type(e).__name__})"


def _pair_covers_host(cert_path: str, hostname: str) -> bool:
    """Does the certificate name this host (a DNS name, a wildcard or an address among its SANs)?"""
    try:
        import cert_manager
        sans = [x.lower() for x in cert_manager.get_cert_info(cert_path)["sans"]]
    except Exception:
        return False
    host = hostname.strip().lower()
    return host in sans or any(x.startswith("*.") and host.endswith(x[1:]) and host.count(".") == x.count(".") for x in sans)


def _new_certs_dir() -> str:
    """Where this release makes new certificates: data/certs (every release's rollback keeps data/). A pair already
    in certs/ stays where it is and keeps working."""
    return str(PROJECT_DIR / "data" / "certs")


def _mkdir_private(path) -> None:
    """Make the folder and any missing parent with mode 0700 whatever the umask."""
    missing, p = [], Path(path)
    while not p.exists() and p != p.parent:
        missing.append(p)
        p = p.parent
    for q in reversed(missing):
        try:
            os.mkdir(str(q), 0o700)
        except FileExistsError:
            continue
        os.chmod(str(q), 0o700)


def _openssl_selfsigned_pair(hostname: str, certs_dir: str) -> tuple[str, str, str]:
    """Make an RSA 4096 self-signed pair with the openssl command, without touching certs/selfsigned_* until the
    pair has been made and loaded into this Python's TLS library. Returns (cert_path, key_path, "") or
    ("", "", problem). The old files stay as they were when it fails."""
    _mkdir_private(certs_dir)
    stage = tempfile.mkdtemp(prefix=".stage-", dir=certs_dir)
    try:
        os.chmod(stage, 0o700)
        staged_cert, staged_key = str(Path(stage) / "c.pem"), str(Path(stage) / "k.pem")
        result = subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:4096",
                "-keyout", staged_key, "-out", staged_cert,
                "-sha256", "-days", "365", "-nodes",
                "-subj", f"/CN={hostname}/O=Open Relay Portal/OU=Self-Signed",
                "-addext", f"subjectAltName=DNS:{hostname},DNS:localhost,IP:127.0.0.1",
            ],
            capture_output=True, text=True,
        )
        if result.returncode != 0 or not Path(staged_cert).exists() or not Path(staged_key).exists():
            return "", "", result.stderr.strip() or "no certificate was made"
        os.chmod(staged_key, 0o600)
        os.chmod(staged_cert, 0o644)
        loads, why = _can_load_pair(staged_cert, staged_key)
        if not loads:
            return "", "", f"openssl made a certificate this server cannot use: {why}"
        cert_path = str(Path(certs_dir) / "selfsigned_cert.pem")
        key_path = str(Path(certs_dir) / "selfsigned_key.pem")
        os.replace(staged_key, key_path)
        os.replace(staged_cert, cert_path)
        return cert_path, key_path, ""
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def _get_cert_summary(cert_path: str) -> str:
    """Get a one-line summary of a certificate, or empty string on error."""
    try:
        import cert_manager
        info = cert_manager.get_cert_info(cert_path)
        cn = info.get("subject", {}).get("CN", "unknown")
        days = info.get("days_until_expiry", 0)
        method = info.get("method", "unknown")
        if days <= 0:
            return f"  CN={cn}, method={method}, EXPIRED"
        return f"  CN={cn}, method={method}, expires in {days} days"
    except Exception:
        return ""


def _auto_generate_selfsigned(hostname: str) -> tuple[str, str, str]:
    """Auto-generate a self-signed cert without user interaction.

    Tries cert_manager first, then openssl CLI as fallback.
    Returns (cert_path, key_path, "selfsigned") or ("", "", "") on failure.
    """
    certs_dir = _new_certs_dir()

    # Try cert_manager (Python cryptography library)
    if _check_cryptography_available():
        try:
            import cert_manager
            for folder in (certs_dir, str(PROJECT_DIR / "certs")):      # the new place, then where earlier releases put it
                existing_cert = str(Path(folder) / "selfsigned_cert.pem")
                existing_key = str(Path(folder) / "selfsigned_key.pem")
                if (Path(existing_cert).exists() and Path(existing_key).exists()
                        and _can_load_pair(existing_cert, existing_key)[0] and _pair_covers_host(existing_cert, hostname)):
                    print(f"  Using the self-signed certificate already in {folder} (it covers this host name).")
                    return existing_cert, existing_key, "selfsigned"
            cert_path, key_path = cert_manager.generate_self_signed_cert(
                hostname, certs_dir, validity_days=365, overwrite=True, require_loadable=True
            )
            if Path(cert_path).exists() and Path(key_path).exists():
                print(f"  Certificate: {cert_path}")
                print(f"  Private key: {key_path}")
                print()
                print("  NOTE: Self-signed certificates cause browser warnings.")
                print("  Users must click 'Advanced' > 'Proceed' on first visit.")
                print("  For production, switch to Let's Encrypt via Admin Panel.\n")
                return cert_path, key_path, "selfsigned"
        except Exception as e:
            print(f"  cert_manager failed: {e}")

    # Fallback: openssl CLI
    if shutil.which("openssl"):
        try:
            cert_path, key_path, problem = _openssl_selfsigned_pair(hostname, certs_dir)
            if cert_path:
                print(f"  Certificate: {cert_path}")
                print(f"  Private key: {key_path}")
                print()
                print("  NOTE: Self-signed certificates cause browser warnings.")
                print("  Users must click 'Advanced' > 'Proceed' on first visit.")
                print("  For production, switch to Let's Encrypt via Admin Panel.\n")
                return cert_path, key_path, "selfsigned"
            else:
                print(f"  openssl failed: {problem}")
        except Exception as e:
            print(f"  openssl failed: {e}")

    # Both methods failed
    print("  Could not auto-generate certificate.")
    print("  Neither Python cryptography nor openssl are available.\n")
    return "", "", ""


def _check_cryptography_available() -> bool:
    """Check if the cryptography library is importable."""
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        return False


def _install_cryptography() -> bool:
    """Attempt to install the cryptography library. Returns True on success."""
    print("  Installing cryptography library...")
    venv_pip = PROJECT_DIR / "venv" / "bin" / "pip"
    pip_cmd = str(venv_pip) if venv_pip.exists() else "pip3"

    result = subprocess.run(
        [pip_cmd, "install", "--disable-pip-version-check", "cryptography", "-q"],
        capture_output=True, text=True,
    )
    if result.returncode == 0:
        print("  cryptography installed successfully.")
        return True
    else:
        # Try system pip
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "cryptography", "-q"],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            print("  cryptography installed successfully.")
            return True
        print(f"  ERROR: Failed to install cryptography: {result.stderr.strip()}")
        return False


def _setup_ssl(hostname: str, existing_config: dict) -> tuple[str, str, str]:
    """Set up SSL based on user's choice. Returns (cert_path, key_path, method)."""
    certs_dir = _new_certs_dir()

    print("  How would you like to handle TLS certificates?\n")
    ssl_choice = _prompt_choice(
        "Select certificate method:",
        [
            "Self-signed (auto-generate, good for dev/LAN)",
            "Let's Encrypt (free trusted cert, requires public DNS + port 80)",
            "Custom certificate (bring your own cert files)",
        ],
    )

    if ssl_choice == 1:
        return _setup_ssl_selfsigned(hostname, certs_dir, existing_config)
    elif ssl_choice == 2:
        return _setup_ssl_letsencrypt(hostname, certs_dir, existing_config)
    else:
        return _setup_ssl_custom(hostname, existing_config)


def _setup_ssl_selfsigned(
    hostname: str, certs_dir: str, existing_config: dict
) -> tuple[str, str, str]:
    """Generate a self-signed certificate."""
    print("\n  Generating self-signed certificate...")

    # Ensure cryptography is available
    if not _check_cryptography_available():
        print("  The 'cryptography' Python library is required.")
        install = _prompt_yes_no("Install it now?", default_yes=True)
        if install:
            if not _install_cryptography():
                print("\n  Cannot generate certificate without cryptography library.")
                print("  Falling back to openssl command-line tool...\n")
                return _setup_ssl_selfsigned_openssl(hostname, certs_dir)
        else:
            print("  Trying openssl command-line tool instead...\n")
            return _setup_ssl_selfsigned_openssl(hostname, certs_dir)

    try:
        import cert_manager
        cert_path, key_path = cert_manager.generate_self_signed_cert(
            hostname, certs_dir, validity_days=365, overwrite=True, require_loadable=True
        )
        # Verify the files were actually created
        if not Path(cert_path).exists() or not Path(key_path).exists():
            raise FileNotFoundError("Certificate files were not created")

        print(f"  Certificate: {cert_path}")
        print(f"  Private key: {key_path}")
        print()
        print("  NOTE: Self-signed certificates cause browser warnings.")
        print("  Users must click 'Advanced' > 'Proceed' on first visit.")
        print("  For production, use Let's Encrypt or a trusted CA.")
        return cert_path, key_path, "selfsigned"
    except Exception as e:
        print(f"  ERROR: cert_manager failed: {e}")
        print("  Trying openssl command-line tool...\n")
        return _setup_ssl_selfsigned_openssl(hostname, certs_dir)


def _setup_ssl_selfsigned_openssl(
    hostname: str, certs_dir: str
) -> tuple[str, str, str]:
    """Fallback: generate self-signed cert using openssl CLI."""
    if not shutil.which("openssl"):
        print("  ERROR: Neither cryptography library nor openssl found.")
        print("  Install one of:")
        print("    pip install cryptography")
        print("    apt install openssl")
        print()
        print("  Setup cannot continue without TLS certificates.")
        sys.exit(1)

    cert_path, key_path, problem = _openssl_selfsigned_pair(hostname, certs_dir)
    if not cert_path:
        print(f"  ERROR: openssl failed: {problem}")
        print("  Setup cannot continue without TLS certificates.")
        sys.exit(1)

    print(f"  Certificate: {cert_path}")
    print(f"  Private key: {key_path}")
    print()
    print("  NOTE: Self-signed certificates cause browser warnings.")
    print("  Users must click 'Advanced' > 'Proceed' on first visit.")
    return cert_path, key_path, "selfsigned"


def _setup_ssl_letsencrypt(
    hostname: str, certs_dir: str, existing_config: dict
) -> tuple[str, str, str]:
    """Obtain a Let's Encrypt certificate."""
    print()

    # Pre-flight checks
    problems = []

    # Check certbot installed
    if not shutil.which("certbot"):
        problems.append("certbot is not installed (install with: sudo apt install certbot)")

    # Check hostname isn't localhost/IP
    if hostname in ("localhost", "127.0.0.1", "::1") or hostname.startswith("192.168.") or hostname.startswith("10."):
        problems.append(f"'{hostname}' is a local address — Let's Encrypt requires a public domain name")

    # Check port 80 available (needed for HTTP-01 challenge)
    if not _check_port_available(80):
        # Check what's using it
        port80_user = _get_port_user(80)
        if port80_user:
            problems.append(f"Port 80 is in use by {port80_user} — Let's Encrypt needs port 80 for verification")
        else:
            problems.append("Port 80 is in use — Let's Encrypt needs port 80 for HTTP challenge")

    # Check running as root (certbot typically needs root)
    if os.geteuid() != 0:
        problems.append("Not running as root — certbot usually requires sudo")

    if problems:
        print("  Pre-flight checks found issues:\n")
        for p in problems:
            print(f"    - {p}")
        print()
        proceed = _prompt_yes_no("Try anyway?", default_yes=False)
        if not proceed:
            print()
            retry = _prompt_choice(
                "Select alternative:",
                ["Self-signed (recommended)", "Custom certificate", "Exit setup"],
            )
            if retry == 1:
                return _setup_ssl_selfsigned(hostname, certs_dir, existing_config)
            elif retry == 2:
                return _setup_ssl_custom(hostname, existing_config)
            else:
                sys.exit(1)

    email = _prompt_input("Enter email for Let's Encrypt notifications")
    config_email_holder = {"CERT_EMAIL": email}

    print(f"\n  Requesting certificate for {hostname}...")
    print("  This may take 30-60 seconds...\n")

    try:
        import cert_manager
        success, message = cert_manager.request_letsencrypt_cert(hostname, email)
        if success:
            cert_path, key_path = cert_manager.get_letsencrypt_cert_paths(hostname)

            # Verify cert files exist
            if not Path(cert_path).exists():
                print(f"  ERROR: Certificate file not found after issuance: {cert_path}")
                print("  certbot may have saved to a different path.")
                # Try to find it
                found = _find_letsencrypt_cert(hostname)
                if found:
                    cert_path, key_path = found
                    print(f"  Found certificate at: {cert_path}")
                else:
                    print("  Falling back to self-signed.")
                    return _setup_ssl_selfsigned(hostname, certs_dir, existing_config)

            loads, why = _can_load_pair(cert_path, key_path)
            if not loads:
                print(f"  The certificate was issued, but this server cannot use it: {why}")
                print("  Falling back to self-signed.")
                return _setup_ssl_selfsigned(hostname, certs_dir, existing_config)

            cert_manager.install_renewal_hook("portal")
            print(f"  Success! Certificate issued.")
            print(f"  Certificate: {cert_path}")
            print(f"  Private key: {key_path}")
            print(f"  Auto-renewal hook installed.")

            # Store email for renewal notifications
            return cert_path, key_path, "letsencrypt"
        else:
            print(f"  ERROR: {message}")
            print()
            retry = _prompt_choice(
                "Select alternative:",
                ["Self-signed (recommended)", "Custom certificate", "Exit setup"],
            )
            if retry == 1:
                return _setup_ssl_selfsigned(hostname, certs_dir, existing_config)
            elif retry == 2:
                return _setup_ssl_custom(hostname, existing_config)
            else:
                sys.exit(1)
    except ImportError:
        print("  ERROR: cryptography library not available for cert validation.")
        print("  Attempting certbot directly...\n")

        # Run certbot directly without cert_manager
        if shutil.which("certbot"):
            result = subprocess.run(
                [
                    "certbot", "certonly", "--non-interactive", "--agree-tos",
                    "--email", email, "-d", hostname,
                    "--standalone", "--preferred-challenges", "http",
                ],
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode == 0:
                cert_path, key_path = _letsencrypt_live_paths(hostname)
                if Path(cert_path).exists():
                    loads, why = _can_load_pair(cert_path, key_path)
                    if loads:
                        print(f"  Success! Certificate issued.")
                        print(f"  Certificate: {cert_path}")
                        print(f"  Private key: {key_path}")
                        return cert_path, key_path, "letsencrypt"
                    print(f"  The certificate was issued, but this server cannot use it: {why}")

            error = result.stderr.strip() or result.stdout.strip()
            print(f"  ERROR: certbot failed: {error}")

        print()
        retry = _prompt_choice(
            "Select alternative:",
            ["Self-signed (recommended)", "Custom certificate", "Exit setup"],
        )
        if retry == 1:
            return _setup_ssl_selfsigned(hostname, certs_dir, existing_config)
        elif retry == 2:
            return _setup_ssl_custom(hostname, existing_config)
        else:
            sys.exit(1)


def _setup_ssl_custom(
    hostname: str, existing_config: dict
) -> tuple[str, str, str]:
    """Configure custom certificate paths."""
    print()
    default_cert = existing_config.get("SSL_CERT", "")
    default_key = existing_config.get("SSL_KEY", "")

    cert_path = _prompt_input(
        "Path to certificate PEM file",
        default_cert if default_cert else ""
    )
    key_path = _prompt_input(
        "Path to private key PEM file",
        default_key if default_key else ""
    )

    # Validate files exist
    if not Path(cert_path).exists():
        print(f"\n  ERROR: Certificate file not found: {cert_path}")
        retry = _prompt_yes_no("Re-enter paths?", default_yes=True)
        if retry:
            return _setup_ssl_custom(hostname, existing_config)
        else:
            print("  WARNING: Server will fail to start without valid certificate.")

    if not Path(key_path).exists():
        print(f"\n  ERROR: Key file not found: {key_path}")
        retry = _prompt_yes_no("Re-enter paths?", default_yes=True)
        if retry:
            return _setup_ssl_custom(hostname, existing_config)
        else:
            print("  WARNING: Server will fail to start without valid key.")

    # This server must be able to load the pair: it exits at start-up when it cannot
    if Path(cert_path).exists() and Path(key_path).exists():
        loads, why = _can_load_pair(cert_path, key_path)
        if not loads:
            print(f"\n  ERROR: this server cannot use that certificate: {why}")
            if _prompt_yes_no("Re-enter paths?", default_yes=True):
                return _setup_ssl_custom(hostname, existing_config)
            print("  Making a self-signed certificate instead, so the server can start.")
            return _setup_ssl_selfsigned(hostname, _new_certs_dir(), existing_config)

    # Validate the pair if both exist
    if Path(cert_path).exists() and Path(key_path).exists():
        try:
            import cert_manager
            cert_data = Path(cert_path).read_bytes()
            key_data = Path(key_path).read_bytes()
            is_valid, error = cert_manager.validate_cert_key_pair(cert_data, key_data)
            if is_valid:
                info = _get_cert_summary(cert_path)
                print(f"  Certificate and key validated successfully.")
                if info:
                    print(f"  {info}")
            else:
                print(f"  WARNING: {error}")
                print("  The server may fail to start with mismatched cert/key.")
        except ImportError:
            # Try openssl verify as fallback
            result = subprocess.run(
                ["openssl", "x509", "-in", cert_path, "-noout", "-dates"],
                capture_output=True, text=True,
            )
            if result.returncode == 0:
                print(f"  Certificate readable. Dates: {result.stdout.strip()}")
            else:
                print("  Could not validate certificate (cryptography library not available).")
        except Exception as e:
            print(f"  WARNING: Validation error: {e}")

    return cert_path, key_path, "custom"


def _letsencrypt_live_paths(hostname: str) -> tuple[str, str]:
    return (f"/etc/letsencrypt/live/{hostname}/fullchain.pem", f"/etc/letsencrypt/live/{hostname}/privkey.pem")


def _find_letsencrypt_cert(hostname: str) -> tuple[str, str] | None:
    """Search for Let's Encrypt cert in common locations."""
    candidates = [
        (f"/etc/letsencrypt/live/{hostname}/fullchain.pem",
         f"/etc/letsencrypt/live/{hostname}/privkey.pem"),
        (f"/etc/letsencrypt/live/{hostname}-0001/fullchain.pem",
         f"/etc/letsencrypt/live/{hostname}-0001/privkey.pem"),
    ]
    for cert, key in candidates:
        if Path(cert).exists() and Path(key).exists():
            return cert, key
    return None


def _get_port_user(port: int) -> str:
    """Get the process name using a given port, or empty string."""
    try:
        result = subprocess.run(
            ["ss", "-tlnp", f"sport = :{port}"],
            capture_output=True, text=True, timeout=5,
        )
        for line in result.stdout.splitlines()[1:]:  # Skip header
            if f":{port}" in line:
                # Extract process name from users:(("name",pid=...))
                if 'users:' in line:
                    start = line.index('users:')
                    return line[start:].split('"')[1] if '"' in line[start:] else "unknown"
        return ""
    except Exception:
        return ""


def _write_env(env_path: Path, config: dict) -> None:
    """Write .env file from config dict, backing up existing."""
    if env_path.exists():
        backup = env_path.with_name(".env.backup")
        shutil.copy2(env_path, backup)
        print(f"  Existing .env backed up to: {backup}")

    lines = [
        "# Open Relay Portal Configuration",
        f"# Generated by setup wizard",
        "",
        "# JWT Authentication",
        f"JWT_SECRET={config.get('JWT_SECRET', '')}",
        "",
        "# Server",
        f"HOST={config.get('HOST', '0.0.0.0')}",
        f"PORT={config.get('PORT', '443')}",
        f"HOSTNAME={config.get('HOSTNAME', 'localhost')}",
    ]

    if config.get("STREAM_HOSTNAME") and config["STREAM_HOSTNAME"] != config.get("HOSTNAME"):
        lines.append(f"STREAM_HOSTNAME={config['STREAM_HOSTNAME']}")

    lines.extend([
        "",
        "# TLS Certificate",
        f"SSL_CERT={config.get('SSL_CERT', '')}",
        f"SSL_KEY={config.get('SSL_KEY', '')}",
        f"CERT_METHOD={config.get('CERT_METHOD', '')}",
    ])

    if config.get("CERT_EMAIL"):
        lines.append(f"CERT_EMAIL={config['CERT_EMAIL']}")

    lines.extend([
        "",
        "# Database",
        f"DATABASE_PATH={config.get('DATABASE_PATH', str(PROJECT_DIR / 'portal.db'))}",
    ])

    # Add optional settings that exist
    optional_lines = []
    optional_keys = {
        "TOKEN_EXPIRY_HOURS": "Token Expiry",
        "RATE_LIMIT_REQUESTS": "Rate Limiting",
        "RATE_LIMIT_WINDOW": "Rate Limiting",
        "SHODAN_API_KEY": "Shodan",
        "RTMP_PLAIN_ENABLED": "RTMP",
        "RTMP_PLAIN_PORT": "RTMP",
        "STUN_SERVER": "Voice Chat",
        "TURN_SERVER": "Voice Chat",
        "TURN_USERNAME": "Voice Chat",
        "TURN_PASSWORD": "Voice Chat",
    }
    current_section = None
    for key, section in optional_keys.items():
        if key in config and config[key]:
            if section != current_section:
                optional_lines.append("")
                optional_lines.append(f"# {section}")
                current_section = section
            optional_lines.append(f"{key}={config[key]}")

    lines.extend(optional_lines)

    # Write any extra keys not already covered (user-added custom vars)
    written_keys = {
        "JWT_SECRET", "HOST", "PORT", "HOSTNAME", "STREAM_HOSTNAME",
        "SSL_CERT", "SSL_KEY", "CERT_METHOD", "CERT_EMAIL", "DATABASE_PATH",
    }
    written_keys.update(optional_keys.keys())
    extra_keys = sorted(k for k in config if k not in written_keys and config[k])
    if extra_keys:
        lines.append("")
        lines.append("# Additional settings")
        for key in extra_keys:
            lines.append(f"{key}={config[key]}")

    lines.append("")

    env_path.write_text("\n".join(lines))
    os.chmod(str(env_path), 0o600)


# The MediaMTX release setup installs. It must publish checksums.sha256 (v1.13.0 and later do): the download is refused
# without it. 1.21.3 is the version the portal runs in production.
MEDIAMTX_VERSION = "1.21.3"
MEDIAMTX_URL = (
    f"https://github.com/bluenviron/mediamtx/releases/download/"
    f"v{MEDIAMTX_VERSION}/mediamtx_v{MEDIAMTX_VERSION}_linux_amd64.tar.gz"
)


_MEDIAMTX_HEADERS = {"User-Agent": "open-relay-portal-setup"}
_MEDIAMTX_DOWNLOAD_BASE = "https://github.com"   # a test points it at a loopback fake


def _download_capped(request, dest, max_bytes: int):
    """Read the answer to `request` (at most `max_bytes`) into the file `dest`, or return it as bytes when `dest`
    is None. A bigger answer raises mediamtx_integrity.IntegrityError."""
    import urllib.request
    import mediamtx_integrity

    class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
        """At most MAX_REDIRECTS hops, https only, only to GitHub's own hosts (the configured base excepted)."""
        max_redirections = mediamtx_integrity.MAX_REDIRECTS

        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not mediamtx_integrity.redirect_allowed(newurl, (_MEDIAMTX_DOWNLOAD_BASE,)):
                raise mediamtx_integrity.IntegrityError(
                    f"the download was sent on to {newurl.split('/')[2][:60] if '//' in newurl else '?'}, "
                    f"which setup does not follow (only https to GitHub's own hosts)")
            # urllib reads the whole body of a redirect answer (fp.read()) before it follows it, with no limit of
            # its own: take what a redirect may carry here, so that read finds nothing left to wait for.
            if len(fp.read(mediamtx_integrity.MAX_REDIRECT_BODY_BYTES + 1)) > mediamtx_integrity.MAX_REDIRECT_BODY_BYTES:
                raise mediamtx_integrity.IntegrityError(
                    f"a redirect answer is larger than the {mediamtx_integrity.MAX_REDIRECT_BODY_BYTES} bytes accepted")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    # No proxy setting from the environment, no cookies (urllib keeps none here), redirects checked.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _CheckedRedirects())
    buf = bytearray()
    total = 0
    with opener.open(request, timeout=120) as resp:
        length = resp.headers.get("Content-Length")
        if length and length.isdigit() and int(length) > max_bytes:
            raise mediamtx_integrity.IntegrityError(f"the download is larger than the {max_bytes} bytes accepted")
        out = open(dest, "wb") if dest is not None else None
        try:
            while True:
                chunk = resp.read(1 << 16)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise mediamtx_integrity.IntegrityError(
                        f"the download is larger than the {max_bytes} bytes accepted")
                if out is not None:
                    out.write(chunk)
                else:
                    buf += chunk
        finally:
            if out is not None:
                out.close()
    return bytes(buf)


def install_mediamtx(install_dir: str = "/usr/local/bin", version: str = None) -> bool:
    """Download and install MediaMTX binary. Returns True on success."""
    import tarfile
    import tempfile
    import urllib.request

    import mediamtx_integrity

    version = (version or MEDIAMTX_VERSION).strip()
    try:
        version = mediamtx_integrity.tag_version(version)      # the one strict check, before any address is built
    except mediamtx_integrity.IntegrityError as e:
        print(f"  ERROR: not a MediaMTX version: {e}")
        return False
    url = (
        f"https://github.com/bluenviron/mediamtx/releases/download/"
        f"v{version}/mediamtx_v{version}_linux_amd64.tar.gz"
    )
    dest = Path(install_dir) / "mediamtx"

    print(f"  Downloading MediaMTX v{version}...")
    print(f"  URL: {url}")

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            tarball = Path(tmpdir) / "mediamtx.tar.gz"

            # Download the archive and the release's checksum file, and compare before anything is unpacked.
            # This detects a corrupted or swapped archive, not a compromised release (same origin).
            import mediamtx_integrity
            name = mediamtx_integrity.archive_name(version)
            url, checksum_url = mediamtx_integrity.release_urls(_MEDIAMTX_DOWNLOAD_BASE, version)
            try:
                checksum_text = _download_capped(
                    urllib.request.Request(checksum_url, headers=_MEDIAMTX_HEADERS), None,
                    mediamtx_integrity.MAX_CHECKSUM_BYTES).decode("utf-8", errors="replace")
            except urllib.error.HTTPError as e:
                print(f"  ERROR: no {mediamtx_integrity.CHECKSUM_ASSET} for v{version} (HTTP {e.code}); "
                      f"nothing was installed.")
                print("  MediaMTX releases before v1.13.0 publish no checksum file; pick a newer version.")
                return False
            except mediamtx_integrity.IntegrityError as e:
                print(f"  ERROR: {mediamtx_integrity.CHECKSUM_ASSET}: {e}; nothing was installed.")
                return False
            try:
                mediamtx_integrity.expected_digest(checksum_text, name)
                _download_capped(urllib.request.Request(url, headers=_MEDIAMTX_HEADERS), tarball,
                                 mediamtx_integrity.MAX_ARCHIVE_BYTES)
                mediamtx_integrity.verify_archive(tarball, name, checksum_text)
            except mediamtx_integrity.IntegrityError as e:
                print(f"  ERROR: {e}; nothing was installed.")
                return False
            print(f"  Downloaded ({tarball.stat().st_size // 1024 // 1024} MB), SHA-256 matches {mediamtx_integrity.CHECKSUM_ASSET}")

            # Extract just the binary
            with tarfile.open(str(tarball), "r:gz") as tar:
                members = [m for m in tar.getmembers() if m.name == "mediamtx"]
                if not members:
                    # Try any member that looks like the binary
                    members = [m for m in tar.getmembers() if "mediamtx" in m.name and not m.name.endswith(".yml")]
                if not members:
                    print("  ERROR: mediamtx binary not found in archive")
                    return False
                tar.extract(members[0], tmpdir)
                extracted = Path(tmpdir) / members[0].name

                # Install to destination
                is_root = os.geteuid() == 0 or os.access(str(dest.parent), os.W_OK)    # no sudo needed
                if is_root:
                    shutil.copy2(str(extracted), str(dest))
                    os.chmod(str(dest), 0o755)
                else:
                    result = subprocess.run(
                        ["sudo", "cp", str(extracted), str(dest)],
                        capture_output=True, text=True,
                    )
                    if result.returncode != 0:
                        print(f"  ERROR: Failed to install: {result.stderr.strip()}")
                        return False
                    subprocess.run(["sudo", "chmod", "755", str(dest)],
                                   capture_output=True, text=True)

        # Verify
        result = subprocess.run([str(dest), "--help"], capture_output=True, text=True, timeout=5)
        if result.returncode == 0 or "mediamtx" in (result.stdout + result.stderr).lower():
            print(f"  Installed: {dest}")
            return True
        else:
            print(f"  WARNING: Binary installed but verification failed")
            return True

    except urllib.error.HTTPError as e:
        print(f"  ERROR: Download failed: HTTP {e.code}")
        print(f"  Check that version v{version} exists at:")
        print(f"    https://github.com/bluenviron/mediamtx/releases")
        return False
    except Exception as e:
        print(f"  ERROR: {e}")
        return False


def _setup_gameservers(existing_config: dict, config: dict) -> None:
    """Optional: the Linux account game servers (Palworld, Valheim, etc. via
    the Game Servers admin tab) run as. Portal itself typically runs as root
    for port 443 and system control — game servers must NOT run as that
    account, so this has no default and is skipped unless the operator opts
    in. Writes into `config` (picked up by the caller's _write_env call)."""
    print("  Lets the admin panel deploy/manage dedicated game servers")
    print("  (SteamCMD-based: Palworld, Valheim, Project Zomboid, etc.)")
    print("  Skip this if you don't plan to use that feature.\n")

    existing_user = existing_config.get("PORTAL_GAMESERVER_USER", "")
    configure = _prompt_yes_no(
        "Configure game servers now?", default_yes=bool(existing_user),
    )
    if not configure:
        print("  Skipped. Set PORTAL_GAMESERVER_USER in .env later to enable this.")
        return

    import pwd

    # A sensible guess when this wizard itself was launched via `sudo` — the
    # account that ran `sudo` is almost always the one that should run game
    # servers too, never root (SUDO_USER is unset when already running as
    # root directly, e.g. inside a container, so this is only ever a guess).
    suggested = existing_user or os.environ.get("SUDO_USER", "")
    while True:
        run_as = _prompt_input(
            "Linux account for game servers to run as (must already exist, "
            "must NOT be root)",
            suggested,
        )
        if not run_as:
            print("  A value is required — press Ctrl+C to abort setup instead if you want to skip.")
            continue
        if run_as == "root":
            print("  Refusing 'root' — pick (or create) a separate, unprivileged account.")
            continue
        try:
            home = pwd.getpwnam(run_as).pw_dir
        except KeyError:
            print(f"  No such Linux account: {run_as!r}. Create it first (e.g. `sudo useradd -m {run_as}`), then retry.")
            continue
        break
    config["PORTAL_GAMESERVER_USER"] = run_as
    print(f"  Game servers will run as: {run_as} (home: {home})")

    default_steamcmd = os.path.join(home, "steamcmd", "steamcmd.sh")
    steamcmd = _prompt_input(
        "steamcmd.sh location (leave default unless it's installed elsewhere)",
        existing_config.get("PORTAL_STEAMCMD", default_steamcmd),
    )
    if steamcmd and steamcmd != default_steamcmd:
        config["PORTAL_STEAMCMD"] = steamcmd

    default_gamedata = existing_config.get("PORTAL_GAMEDATA_ROOT", "/mnt/gamedata")
    gamedata_root = _prompt_input(
        "Game data directory (first storage location — more can be added "
        "later from Admin > Game Servers > Storage Locations)",
        default_gamedata,
    )
    if gamedata_root:
        config["PORTAL_GAMEDATA_ROOT"] = gamedata_root

    print("\n  Reminder: this account needs passwordless sudo configured for Portal")
    print("  (running as root) to manage it — see docs/ARCHITECTURE.md.")


def _setup_mediamtx() -> None:
    """Check for MediaMTX and offer to install if missing."""
    existing = shutil.which("mediamtx")

    if existing:
        print(f"  MediaMTX found: {existing}")
        # Try to get version
        try:
            result = subprocess.run(
                [existing, "--help"], capture_output=True, text=True, timeout=5,
            )
            output = result.stdout + result.stderr
            if "v" in output:
                for line in output.splitlines():
                    if line.strip().startswith("mediamtx") or "v" in line.lower():
                        print(f"  {line.strip()}")
                        break
        except Exception:
            pass

        reinstall = _prompt_yes_no(
            f"Reinstall/update to v{MEDIAMTX_VERSION}?", default_yes=False,
        )
        if not reinstall:
            print("  Keeping existing installation.")
            return

    else:
        print("  MediaMTX is not installed.")
        print("  MediaMTX is required for live streaming (RTMPS/HLS).")
        print(f"  Version: v{MEDIAMTX_VERSION}\n")
        install = _prompt_yes_no("Download and install MediaMTX?", default_yes=True)
        if not install:
            print("  Skipped. Streaming features will not work without MediaMTX.")
            print("  Install later with: sudo python server.py install-mediamtx")
            return

    if install_mediamtx():
        print("  MediaMTX is ready for streaming.")
    else:
        print("  MediaMTX installation failed.")
        print("  Install manually: https://github.com/bluenviron/mediamtx/releases")
        print("  Or retry: sudo python server.py install-mediamtx")


FAIL2BAN_JAIL_PATH = "/etc/fail2ban/jail.d/portal-sshd.local"


def _current_ssh_client_ip() -> str:
    """Best guess at the operator's own address, to keep them out of bans.
    SSH_CLIENT is dropped by sudo's env_reset, so fall back to `who -m`."""
    ip = os.environ.get("SSH_CLIENT", "").split(" ")[0]
    if ip:
        return ip
    try:
        out = subprocess.run(["who", "-m"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if "(" in out and ")" in out:
        host = out[out.index("(") + 1:out.index(")")]
        try:
            import ipaddress
            ipaddress.ip_address(host)
            return host
        except ValueError:
            pass
    return ""


def _fail2ban_jail_text(ignore_ips: list[str]) -> str:
    ignore = " ".join(["127.0.0.1/8", "::1", *ignore_ips])
    return (
        "# Managed by Open Relay Portal setup (server.py install-fail2ban).\n"
        "# Bans IPs that repeatedly fail SSH auth. Re-run the installer to change.\n"
        "[DEFAULT]\n"
        f"ignoreip = {ignore}\n"
        "\n"
        "[sshd]\n"
        "enabled  = true\n"
        "# Debian 12+ has no /var/log/auth.log by default; read the journal.\n"
        "backend  = systemd\n"
        "maxretry = 5\n"
        "findtime = 10m\n"
        "bantime  = 1h\n"
    )


def install_fail2ban(ignore_ips: list[str] | None = None) -> bool:
    """Install fail2ban with an SSH jail (Debian/Ubuntu). Idempotent: re-running
    rewrites the jail file and restarts fail2ban. Returns True on success."""
    import ipaddress

    ignore_ips = list(ignore_ips or [])
    for ip in ignore_ips:
        try:
            ipaddress.ip_network(ip, strict=False)
        except ValueError:
            print(f"  ERROR: not an IP address or CIDR range: {ip!r}")
            return False

    if not shutil.which("apt-get"):
        print("  fail2ban auto-install supports Debian/Ubuntu (apt) only.")
        print(f"  Install it with your package manager, then write this to {FAIL2BAN_JAIL_PATH}:\n")
        print(_fail2ban_jail_text(ignore_ips))
        return False

    sudo = [] if os.geteuid() == 0 else ["sudo"]

    def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
        return subprocess.run(sudo + cmd, capture_output=True, text=True, **kw)

    print("  Installing fail2ban (apt)...")
    result = run(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
                  "fail2ban", "python3-systemd"], timeout=600)
    if result.returncode != 0:
        print(f"  ERROR: apt-get failed: {result.stderr.strip()[-500:]}")
        return False

    jail = _fail2ban_jail_text(ignore_ips)
    result = run(["tee", FAIL2BAN_JAIL_PATH], input=jail)
    if result.returncode != 0:
        print(f"  ERROR: could not write {FAIL2BAN_JAIL_PATH}: {result.stderr.strip()}")
        return False
    print(f"  Jail written: {FAIL2BAN_JAIL_PATH}")

    result = run(["fail2ban-client", "-t"])
    if result.returncode != 0:
        print(f"  ERROR: fail2ban config test failed:\n{(result.stdout + result.stderr).strip()[-800:]}")
        return False

    run(["systemctl", "enable", "fail2ban"])
    result = run(["systemctl", "restart", "fail2ban"])
    if result.returncode != 0:
        print(f"  ERROR: fail2ban failed to start: {result.stderr.strip()}")
        print("  Check: sudo journalctl -u fail2ban -n 50")
        return False

    import time
    for _ in range(10):
        status = run(["fail2ban-client", "status", "sshd"])
        if status.returncode == 0:
            print("  fail2ban is running; sshd jail active (5 failures in 10m -> 1h ban).")
            return True
        time.sleep(1)
    print("  WARNING: fail2ban started but the sshd jail did not report status.")
    print("  Check: sudo fail2ban-client status sshd")
    return False


def _setup_fail2ban() -> None:
    """Optional: fail2ban SSH jail. Off by default -- it is host-level
    hardening, not something Portal needs to run."""
    print("  fail2ban bans IPs that repeatedly fail SSH logins (brute-force bots).")
    print("  Optional host hardening -- Portal itself does not depend on it.\n")

    if shutil.which("fail2ban-client"):
        print("  fail2ban is already installed.")
        if not _prompt_yes_no("(Re)write Portal's SSH jail config and restart fail2ban?", default_yes=False):
            print("  Skipped.")
            return
    elif not _prompt_yes_no("Install fail2ban with an SSH jail?", default_yes=False):
        print("  Skipped. Install later with: sudo python3 server.py install-fail2ban")
        return

    print("  Addresses listed here are never banned. Include your own, or a")
    print("  mistyped key could lock you out of SSH for the ban duration.")
    raw = _prompt_input(
        "Never-ban IPs/CIDRs (space-separated, blank for none)",
        _current_ssh_client_ip(),
    )
    if not install_fail2ban(raw.split()):
        print("  fail2ban setup did not complete; Portal setup continues.")


# --- Web Browser on the server (optional, 1.25.0) ---------------------------------------------------------------
# Binary -> Debian/Ubuntu package. The names are the ones rbrowser_launch.availability() looks for (tests/test_setup_rbrowser.py
# keeps this table and that function in step). setup.py does not import rbrowser_launch: it runs before the virtualenv exists.
RBROWSER_BINARIES = (
    (("chromium", "chromium-browser"), "chromium"),
    (("Xvfb",), "xvfb"),
    (("x11vnc",), "x11vnc"),
    (("xauth",), "xauth"),
    (("xrandr",), "x11-xserver-utils"),
    (("xsel",), "xsel"),
)
RBROWSER_OPTIONAL_BINARIES = (("iptables", "ip6tables"), "iptables")
RBROWSER_PRIVACY = ("The Web Browser runs on the server, not on your device. "
                    "Websites see the server's address, not yours.")


def _rbrowser_missing_packages() -> list[str]:
    """Packages (apt names, in table order, no duplicates) for the binaries that are not on PATH."""
    packages: list[str] = []
    for names, package in RBROWSER_BINARIES:
        if not any(shutil.which(n) for n in names) and package not in packages:
            packages.append(package)
    return packages


def _rbrowser_install_command(packages: list[str]) -> list[str]:
    return ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-install-recommends", *packages]


def _setup_rbrowser() -> None:
    """Optional: the packages of the server-side Web Browser. Offers and explains only: nothing is installed without a yes
    (default No), and the feature stays off. It is switched on in Admin > Settings, after the portal's own sandbox check."""
    print("  The Web Browser lets members use a browser that runs on this server and is shown in a page of the portal.")
    print("  " + RBROWSER_PRIVACY)
    print("  It is OFF until a superadmin switches it on in Admin > Settings; this step never switches it on and")
    print("  writes nothing to the configuration. It needs the portal to run as root under systemd (cgroup v2); the")
    print("  sandbox check in Admin decides whether this server can run it. Skip this step if you do not want it.\n")

    packages = _rbrowser_missing_packages()
    if not any(shutil.which(n) for n in RBROWSER_OPTIONAL_BINARIES[0]):
        print("  Optional: iptables (an upload limit for the browser; the browser works without it).")
    if not packages:
        print("  All the programs it needs are already installed. Nothing to do here.")
        return
    print("  Missing packages: " + " ".join(packages))
    line = "apt-get install -y --no-install-recommends " + " ".join(packages)
    if not shutil.which("apt-get"):
        print("  No apt here: install these with your package manager, then run the sandbox check in Admin:")
        print("    " + line)
        return
    if not _prompt_yes_no("Install them now with apt?", default_yes=False):
        print("  Skipped. Later, as root:  " + line)
        return
    sudo = [] if os.geteuid() == 0 else ["sudo"]
    print("  Installing (apt)...")
    result = subprocess.run(sudo + _rbrowser_install_command(packages), capture_output=True, text=True, timeout=900)
    if result.returncode != 0:
        print(f"  ERROR: apt-get failed: {result.stderr.strip()[-500:]}")
        print("  Portal setup continues; the Web Browser stays off.")
        return
    print("  Installed. The Web Browser is still off: switch it on in Admin > Settings after the sandbox check.")


def _setup_venv_and_deps() -> str:
    """Create venv if missing and install dependencies. Returns python path."""
    venv_dir = PROJECT_DIR / "venv"
    venv_python = str(venv_dir / "bin" / "python")
    requirements = PROJECT_DIR / "requirements.txt"

    if venv_dir.exists() and Path(venv_python).exists():
        print(f"  Virtual environment found: {venv_dir}")
        install = _prompt_yes_no("Install/update dependencies?", default_yes=True)
        if install and requirements.exists():
            print("  Installing dependencies...")
            result = subprocess.run(
                [venv_python, "-m", "pip", "install", "--disable-pip-version-check", "-r", str(requirements), "-q"],
                capture_output=True, text=True,
            )
            if result.returncode == 0:
                print("  Dependencies installed successfully.")
            else:
                print(f"  WARNING: pip install failed: {result.stderr.strip()}")
    else:
        print(f"  No virtual environment found at {venv_dir}")
        create = _prompt_yes_no("Create virtual environment and install dependencies?", default_yes=True)
        if create:
            print("  Creating virtual environment...")
            result = subprocess.run(
                [sys.executable, "-m", "venv", str(venv_dir)],
                capture_output=True, text=True,
            )
            if result.returncode != 0:
                print(f"  ERROR: Failed to create venv: {result.stderr.strip()}")
                print(f"  Using current Python: {sys.executable}")
                return sys.executable

            if requirements.exists():
                print("  Installing dependencies...")
                result = subprocess.run(
                    [venv_python, "-m", "pip", "install", "--disable-pip-version-check", "-r", str(requirements), "-q"],
                    capture_output=True, text=True,
                )
                if result.returncode == 0:
                    print("  Dependencies installed successfully.")
                else:
                    print(f"  WARNING: pip install failed: {result.stderr.strip()}")
        else:
            venv_python = sys.executable
            print(f"  Using current Python: {venv_python}")

    return venv_python


def _setup_admin_user(venv_python: str) -> None:
    """Set up the initial admin user (creates or resets password)."""
    print("  Initializing admin user...")
    result = subprocess.run(
        [venv_python, str(PROJECT_DIR / "server.py"), "init"],
        capture_output=True, text=True, cwd=str(PROJECT_DIR),
    )
    output = result.stdout.strip() or result.stderr.strip()
    if output:
        print(output)


def _generate_systemd_service(venv_python: str) -> str:
    """Generate systemd service file content with correct paths."""
    return f"""[Unit]
Description=Open Relay Portal - WebSocket Auth and Relay Server
After=network.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory={PROJECT_DIR}
Environment=PATH=/usr/local/bin:/usr/bin:/bin
ExecStart={venv_python} {PROJECT_DIR}/server.py serve
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=5

# Security hardening
PrivateTmp=true

# Note: Running as root with full capabilities for terminal plugin
# The terminal spawns shells that need setuid/setgid for apt and other tools
# Do NOT add CapabilityBoundingSet or NoNewPrivileges as they break terminal functionality

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier=portal

[Install]
WantedBy=multi-user.target
"""


def _setup_systemd(venv_python: str) -> None:
    """Generate and optionally install systemd service."""
    service_content = _generate_systemd_service(venv_python)

    # Write to project directory first
    local_service = PROJECT_DIR / "portal.service"
    local_service.write_text(service_content)
    print(f"  Service file generated: {local_service}")

    install = _prompt_yes_no("Install systemd service and enable?", default_yes=True)
    if not install:
        print("  Skipped. Install manually with:")
        print(f"    sudo cp {local_service} /etc/systemd/system/")
        print("    sudo systemctl daemon-reload && sudo systemctl enable portal")
        return

    is_root = os.geteuid() == 0
    use_sudo = not is_root

    if use_sudo:
        print("  Not running as root — will use sudo for service installation.")
        print("  (You may be prompted for your password)\n")

    # Copy to systemd
    target = "/etc/systemd/system/portal.service"
    if is_root:
        shutil.copy2(local_service, target)
    else:
        result = subprocess.run(
            ["sudo", "cp", str(local_service), target],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            print(f"  ERROR: Failed to copy service file: {result.stderr.strip()}")
            print(f"  Install manually with:")
            print(f"    sudo cp {local_service} /etc/systemd/system/")
            print(f"    sudo systemctl daemon-reload && sudo systemctl enable --now portal")
            return
    print(f"  Installed to: {target}")

    # Daemon reload
    _run_systemctl(["daemon-reload"], use_sudo)
    print("  systemd reloaded.")

    # Enable
    _run_systemctl(["enable", "portal"], use_sudo)
    print("  Service enabled (will start on boot).")

    start = _prompt_yes_no("Start the portal service now?", default_yes=True)
    if start:
        result = _run_systemctl(["restart", "portal"], use_sudo)
        if result.returncode == 0:
            print("  Portal service started!")
            # Give it a moment to start then check status
            import time
            time.sleep(3)
            status = _run_systemctl(["is-active", "portal"], use_sudo)
            if status.stdout.strip() == "active":
                print("  Service status: RUNNING")
            else:
                print(f"  Service status: {status.stdout.strip()}")
                print("  Check logs with: sudo journalctl -u portal -f")
        else:
            print(f"  WARNING: Failed to start: {result.stderr.strip()}")
            print("  Check logs with: sudo journalctl -u portal -f")


def _run_systemctl(args: list[str], use_sudo: bool = False) -> subprocess.CompletedProcess:
    """Run a systemctl command, optionally with sudo."""
    cmd = ["sudo", "systemctl"] if use_sudo else ["systemctl"]
    cmd.extend(args)
    return subprocess.run(cmd, capture_output=True, text=True)


def _verify_setup(config: dict) -> None:
    """Verify the setup configuration is valid and the server can start."""
    issues = []
    warnings = []

    # Check .env exists
    env_path = PROJECT_DIR / ".env"
    if not env_path.exists():
        issues.append(".env file not found")

    # Check certificate files
    cert_path = config.get("SSL_CERT", "")
    key_path = config.get("SSL_KEY", "")

    if not cert_path:
        issues.append("SSL_CERT is not set")
    elif not Path(cert_path).exists():
        issues.append(f"Certificate file not found: {cert_path}")
    else:
        # Check cert readability
        try:
            Path(cert_path).read_bytes()
        except PermissionError:
            issues.append(f"Cannot read certificate file (permission denied): {cert_path}")

    if not key_path:
        issues.append("SSL_KEY is not set")
    elif not Path(key_path).exists():
        issues.append(f"Private key file not found: {key_path}")
    else:
        try:
            Path(key_path).read_bytes()
        except PermissionError:
            issues.append(f"Cannot read private key file (permission denied): {key_path}")

    # Check key permissions (should be 0o600)
    if key_path and Path(key_path).exists():
        mode = oct(Path(key_path).stat().st_mode)[-3:]
        if mode != "600":
            warnings.append(f"Private key permissions are {mode} (should be 600)")

    # Check JWT secret
    jwt = config.get("JWT_SECRET", "")
    if not jwt or jwt == "change_me_to_a_random_64_char_hex_string":
        issues.append("JWT_SECRET is not set or is the default placeholder")
    elif len(jwt) < 32:
        warnings.append("JWT_SECRET should be at least 32 characters")

    # Check database path is writable
    db_path = Path(config.get("DATABASE_PATH", str(PROJECT_DIR / "portal.db")))
    db_dir = db_path.parent
    if not db_dir.exists():
        warnings.append(f"Database directory does not exist: {db_dir}")
    elif not os.access(str(db_dir), os.W_OK):
        issues.append(f"Database directory is not writable: {db_dir}")

    # Check venv
    venv_python = PROJECT_DIR / "venv" / "bin" / "python"
    if not venv_python.exists():
        warnings.append("Virtual environment not found at venv/")

    # Report
    if issues:
        print("  ISSUES (will prevent server from starting):\n")
        for issue in issues:
            print(f"    [!] {issue}")
        print()

    if warnings:
        print("  WARNINGS:\n")
        for w in warnings:
            print(f"    [~] {w}")
        print()

    if not issues and not warnings:
        print("  All checks passed! Configuration looks good.")
    elif not issues:
        print("  No critical issues found. Server should start successfully.")


def _print_summary(config: dict, venv_python: str) -> None:
    """Print setup completion summary."""
    print()
    print("=" * 50)
    print("  Setup Complete!")
    print("=" * 50)
    print()
    print(f"  Hostname:    {config.get('HOSTNAME', 'localhost')}")
    print(f"  Port:        {config.get('PORT', '443')}")
    print(f"  Certificate: {config.get('CERT_METHOD', 'unknown')}")
    print(f"  SSL Cert:    {config.get('SSL_CERT', 'not set')}")
    print(f"  Database:    {config.get('DATABASE_PATH', 'portal.db')}")
    print(f"  Python:      {venv_python}")
    print()
    print("  Configuration saved to: .env")
    print()
    print("  Quick Commands:")
    print("    sudo systemctl status portal    # Check status")
    print("    sudo systemctl restart portal   # Restart")
    print("    sudo journalctl -u portal -f    # View logs")
    print()

    hostname = config.get("HOSTNAME", "localhost")
    port = config.get("PORT", "443")
    cert_method = config.get("CERT_METHOD", "")

    if port == "443":
        print(f"  Open in browser: https://{hostname}")
    else:
        print(f"  Open in browser: https://{hostname}:{port}")

    if cert_method == "selfsigned":
        print()
        print("  IMPORTANT: Since you're using a self-signed certificate,")
        print("  your browser will show a security warning on first visit.")
        print("  Click 'Advanced' > 'Proceed to site' to continue.")
    print()

    # Troubleshooting hint
    print("  If you see 'page took too long to respond':")
    print("    1. Check if portal is running: sudo systemctl status portal")
    print("    2. Check logs for TLS errors: sudo journalctl -u portal -n 50")
    print("    3. Verify cert exists: ls -la " + config.get("SSL_CERT", "/path/to/cert"))
    print("    4. Re-run setup: sudo python server.py setup")
    print()


if __name__ == "__main__":
    run_setup_wizard()
