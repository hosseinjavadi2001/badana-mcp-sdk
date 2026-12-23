"""Local validation and serving. No publishing or infrastructure changes."""
import argparse
import importlib
import json
import os
from pathlib import Path
import ssl
import sys
import tomllib

from .auth import JWTVerifier
from .asgi import ASGIApplication
from .gateway import GatewayProofVerifier
from .core import BadanaSDK, VERSION
from .settings import SDKSettings, OBOSettings, boolean, required
from .sidecar import BackendClient, HTTPControlAdapter, HTTPProductAdapter


def _secret_provider(secret):
    async def get():
        return secret
    return get


def _tls(env):
    ca = env.get("BADANA_BACKEND_CA_FILE") or None
    cert = env.get("BADANA_BACKEND_CERT_FILE")
    key = env.get("BADANA_BACKEND_KEY_FILE")
    if bool(cert) != bool(key):
        raise ValueError("Both backend certificate and key are required")
    context = ssl.create_default_context(cafile=ca)
    if cert:
        context.load_cert_chain(cert,key)
    return context


def sidecar_from_file(file, env=None, *, profile="signed"):
    """Build from local TOML. Tool definitions are static, reviewed configuration."""
    env = os.environ if env is None else env
    with Path(file).open("rb") as stream:
        data = tomllib.load(stream)
    if set(data) != {"tools"} or not isinstance(data["tools"],list):
        raise ValueError("Expected [[tools]] sections only")
    if profile not in ("signed", "obo"):
        raise ValueError("Invalid profile")
    settings = OBOSettings.from_env(env) if profile == "obo" else SDKSettings.from_env(env)
    control_jwt = getattr(settings, "control_jwt", None)
    origin = required(env,"BADANA_BACKEND_ORIGIN")
    secret = required(env,"BADANA_BACKEND_TOKEN")
    tls = _tls(env)
    backend = BackendClient(origin,_secret_provider(secret),ssl_context=tls)
    adapter = HTTPProductAdapter(backend,allow_writes=boolean(env,"BADANA_BACKEND_ALLOW_WRITES",False))
    control = None
    if control_jwt:
        admin_secret = required(env,"BADANA_BACKEND_CONTROL_TOKEN")
        if secret == admin_secret:
            raise ValueError("Backend control credential must be separate")
        control = HTTPControlAdapter(BackendClient(origin,_secret_provider(admin_secret),ssl_context=tls))
    sdk = BadanaSDK(settings.product,adapter,JWTVerifier(settings.user_jwt),
                    control_adapter=control,
                    control_verifier=JWTVerifier(control_jwt) if control_jwt else None)
    for tool in data["tools"]:
        if not isinstance(tool,dict) or set(tool) != {"name","description","permissions","read_only","input_schema"}:
            raise ValueError("Unexpected tool configuration")
        adapter.register_tool(sdk,**tool)
    return sdk,settings


def load_sdk(spec):
    module,separator,name = spec.partition(":")
    if not separator or not module or not name:
        raise ValueError("Expected module:attribute")
    sdk = getattr(importlib.import_module(module),name)
    if not isinstance(sdk,BadanaSDK):
        raise ValueError("Attribute must be a BadanaSDK instance")
    return sdk


def main(argv=None):
    parser = argparse.ArgumentParser(prog="badana-mcp",description="Badana MCP SDK local tools")
    parser.add_argument("--version",action="version",version=VERSION)
    commands = parser.add_subparsers(dest="command",required=True)
    for cmd in ("manifest","check","serve","obo-plan","obo-enroll"):
        p = commands.add_parser(cmd)
        group = p.add_mutually_exclusive_group(required=True)
        group.add_argument("--sdk",help="Trusted Python module:attribute")
        group.add_argument("--sidecar",help="Local TOML tool definition file")
        if cmd not in ("obo-plan","obo-enroll"):
            p.add_argument("--profile",choices=("signed","obo"),default="signed")
        else:
            p.set_defaults(profile="obo")
            p.add_argument("--upstream",required=True)
            if cmd == "obo-enroll":
                p.add_argument("--approved-envelope",required=True,help="Short-lived deployment-controller artifact")
        if cmd == "serve":
            p.add_argument("--host",default="127.0.0.1")
            p.add_argument("--port",type=int,default=8000)
            p.add_argument("--allowed-host",action="append")
            p.add_argument("--ssl-certfile")
            p.add_argument("--ssl-keyfile")
    p=commands.add_parser("connect",help="Validate or sync the three-setting DanaPol connection")
    p.add_argument("action",choices=("check","sync"))
    args = parser.parse_args(argv)
    try:
        if args.command=="connect":
            from .managed import ManagedConnection,ConfigurationError
            try:
                conn=ManagedConnection.from_env()
                cfg=conn.configuration(force=True)
                print("Connection OK: "+cfg.product.service_slug+"; login_ready="+str(cfg.login_ready))
                if args.action=="sync":
                    result=conn.sync_manifest()
                    print("Draft tools: added="+str(len(result["added"]))+
                          ", changed="+str(len(result["changed"]))+", removed="+str(len(result["removed"])))
                return 0
            except ConfigurationError as exc:
                print(str(exc),file=sys.stderr)
                return 1
        if args.sidecar:
            sdk,settings = sidecar_from_file(args.sidecar,profile=args.profile)
        else:
            sdk,settings = load_sdk(args.sdk),None
        if sdk.config.auth_profile != args.profile:
            raise ValueError("SDK profile does not match the CLI profile")
        app = None
        if args.profile == "obo":
            settings = settings or OBOSettings.from_env()
            app = settings.application(sdk)
        manifest = sdk.manifest()
        if args.command == "obo-plan":
            print(json.dumps(app.registration_plan(args.upstream),ensure_ascii=False,indent=2))
        elif args.command == "obo-enroll":
            from .enrollment import load_approved_envelope, submit_approved_registration
            ack=submit_approved_registration(app.registration_plan(args.upstream),load_approved_envelope(args.approved_envelope))
            print(json.dumps(ack,ensure_ascii=False))
        elif args.command == "manifest":
            print(json.dumps(manifest,ensure_ascii=False,indent=2))
        elif args.command == "check":
            print("Local configuration and manifest OK; network and permissions not tested.")
        else:
            try:
                import uvicorn
            except ImportError:
                print("Install badana-mcp-sdk[serve] to serve.",file=sys.stderr)
                return 2
            hosts = args.allowed_host or (settings.allowed_hosts if settings else None)
            if not hosts:
                raise ValueError("Explicit --allowed-host required")
            cert,key = args.ssl_certfile,args.ssl_keyfile
            if bool(cert) != bool(key):
                raise ValueError("Both TLS certificate and key are required")
            if args.profile == "obo":
                if not cert or args.allowed_host:
                    raise ValueError("OBO requires TLS and configured Host allowlist")
                # Validate certificate/key before listener startup.
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(cert,key)
            else:
                proof = GatewayProofVerifier(issuer=required(os.environ,"BADANA_GATEWAY_PROOF_ISSUER"),
                    audience=required(os.environ,"BADANA_PRODUCT_ORIGIN"),
                    public_keys=required(os.environ,"BADANA_GATEWAY_PUBLIC_KEY"))
                app = ASGIApplication(sdk,allowed_hosts=hosts,gateway_proof=proof)
            tls_options = {"ssl_certfile": cert, "ssl_keyfile": key} if cert else {}
            uvicorn.run(app,host=args.host,port=args.port,proxy_headers=False,**tls_options)
        return 0
    except Exception:
        # Configuration may contain secrets. Never print raw values or exceptions.
        print("SDK configuration or operation failed. Check local configuration and documentation.",file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
