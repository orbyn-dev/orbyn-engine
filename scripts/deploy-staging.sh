#!/usr/bin/env bash
# Deploy staging (api-staging.orbyn.dev) on one Docker host.
#
#   ./scripts/deploy-staging.sh             pull, build, migrate, start, check (engine only)
#   ./scripts/deploy-staging.sh --check     say what it would do and validate the settings; change nothing
#   ./scripts/deploy-staging.sh --no-pull   deploy what is checked out
#   ./scripts/deploy-staging.sh --planner   also pull, build, start and check the optional planner profile
#   ./scripts/deploy-staging.sh --smoke     also start the key service smoke profile
#
# On Windows, run it from Git Bash:
#   "C:\Program Files\Git\bin\bash.exe" ./scripts/deploy-staging.sh
#
# What happens, in order:
#   1. Read .env.staging (never sourced): POSTGRES_PASSWORD, ORBYN_AUTH_SETUP, the tunnel token,
#      optional internal listener settings, and (with --planner) the planner port and checkout.
#   2. Pull this checkout (and the planner's with --planner) via git pull --ff-only, then build
#      the image(s). A failed build stops here and leaves what is running as it was.
#   3. Start Postgres, apply the migrations, then start the server and worker (and planner with --planner).
#   4. Start the Cloudflare tunnel, if CLOUDFLARE_TUNNEL_TOKEN is set.
#   5. Check the server's /health (and the planner's /healthz with --planner) on 127.0.0.1.
# Details: docs/staging.md.
set -euo pipefail
cd "$(dirname "$0")/.."

# Git Bash on Windows rewrites Unix-looking arguments into Windows paths
# (/var/lib/... becomes C:/Program Files/Git/var/lib/...). Harmless elsewhere.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

ENV_FILE=.env.staging
PULL=1 CHECK=0 SMOKE=0 PLANNER=0
for arg in "$@"; do
  case "$arg" in
    --no-pull) PULL=0 ;;
    --check) CHECK=1 ;;
    --planner) PLANNER=1 ;;
    --smoke) SMOKE=1 ;;
    -h | --help) awk 'NR>1 && !/^#/{exit} NR>1{sub(/^# ?/,""); print}' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg (see --help)" >&2; exit 2 ;;
  esac
done

log() { printf '\n==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
# A value from .env.staging without sourcing it (values may contain $ or quotes).
setting() { local v; v=$(grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '\r' || true); echo "${v:-${2:-}}"; }
# Match Docker Compose quote unwrapping and Rust Config::from_lookup whitespace trimming.
normalize_env() {
  local v="$1"
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  case "$v" in
    \"*\") v="${v#\"}"; v="${v%\"}" ;;
    \'*\') v="${v#\'}"; v="${v%\'}" ;;
  esac
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  printf '%s' "$v"
}
# Compose with this stack's file and settings, and the profiles being deployed.
PROFILES=()
dc() { docker compose --env-file "$ENV_FILE" -f compose.staging.yaml ${PROFILES[@]+"${PROFILES[@]}"} "$@"; }

command -v docker >/dev/null 2>&1 || die "docker is not installed or not on PATH."
docker info >/dev/null 2>&1 || die "Docker is not running."
[ -f "$ENV_FILE" ] || die "No $ENV_FILE next to compose.staging.yaml. Copy .env.staging.example to $ENV_FILE and fill it in (docs/staging.md)."

# ---------------------------------------------------------------------------
# 1. Settings
tunnel_token=$(setting CLOUDFLARE_TUNNEL_TOKEN)
server_port=$(setting SERVER_PORT 18080)
case "$server_port" in '' | *[!0-9]*) die "SERVER_PORT must be a port number." ;; esac
planner_port=""
planner_dir=""
if [ "$PLANNER" = 1 ]; then
  planner_port=$(setting PLANNER_PORT 18081)
  planner_dir=$(setting PLANNER_DIR ../orbyn-planner)
  case "$planner_port" in '' | *[!0-9]*) die "PLANNER_PORT must be a port number." ;; esac
fi
internal_addr=$(normalize_env "$(setting ORBYN_INTERNAL_ADDR)")
internal_token=$(normalize_env "$(setting ORBYN_INTERNAL_TOKEN)")
if [ -n "$internal_addr" ] && [ -z "$internal_token" ]; then
  die "ORBYN_INTERNAL_ADDR is set, but ORBYN_INTERNAL_TOKEN is empty. Set ORBYN_INTERNAL_TOKEN (openssl rand -hex 32) so the internal listener is never unauthenticated."
fi
if [ -n "$internal_token" ] && [ -z "$internal_addr" ]; then
  die "ORBYN_INTERNAL_TOKEN is set, but ORBYN_INTERNAL_ADDR is empty. Set ORBYN_INTERNAL_ADDR (for example 0.0.0.0:8081) or clear ORBYN_INTERNAL_TOKEN."
fi
missing=()
for name in POSTGRES_PASSWORD ORBYN_AUTH_SETUP; do
  [ -n "$(setting "$name")" ] || missing+=("$name")
done
if [ "$SMOKE" = 1 ]; then
  for name in KS_OWNER_PASSWORD KS_RUNTIME_PASSWORD KS_HSM_PIN KS_HSM_SO_PIN; do
    [ -n "$(setting "$name")" ] || missing+=("$name")
  done
fi
[ ${#missing[@]} -eq 0 ] || die "$ENV_FILE has no value for: ${missing[*]} (how to make each: docs/staging.md)."
if [ "$PLANNER" = 1 ]; then
  [ -f "$planner_dir/web/Dockerfile" ] || die "No $planner_dir/web/Dockerfile. Clone orbyn-planner next to this checkout, or set PLANNER_DIR in $ENV_FILE."
fi
if [ -z "$tunnel_token" ]; then
  if [ "$PLANNER" = 1 ]; then
    warn "CLOUDFLARE_TUNNEL_TOKEN is empty: staging is only reachable on 127.0.0.1 (server $server_port, planner $planner_port)."
  else
    warn "CLOUDFLARE_TUNNEL_TOKEN is empty: staging is only reachable on 127.0.0.1 (server $server_port)."
  fi
fi

PROFILES=()
[ -z "$tunnel_token" ] || PROFILES+=(--profile tunnel)
[ "$PLANNER" = 0 ] || PROFILES+=(--profile planner)
[ "$SMOKE" = 0 ] || PROFILES+=(--profile smoke)

# Compose applies inline comments, quoting, and shell overrides. Pipe the actual
# settings directly to the checker, never to a temporary file or the console.
check_mail() {
  local interpreter
  interpreter=$(command -v python3 || command -v python) || die "Install Python 3.9+ to check mail settings."
  dc config --format json worker 2>/dev/null | "$interpreter" -I scripts/check_mail_config.py \
    || die "Mail preflight failed. Check the Compose settings and docs/mail.md."
}

if [ "$CHECK" = 1 ]; then
  check_mail
  log "Plan for $(git rev-parse --short HEAD 2>/dev/null || echo '(no git)') (--check changes nothing)"
  if [ "$PULL" = 1 ]; then
    if [ "$PLANNER" = 1 ]; then
      echo "- pull this checkout and $planner_dir (git pull --ff-only)"
    else
      echo "- pull this checkout (git pull --ff-only)"
    fi
  else
    echo "- deploy what is checked out"
  fi
  if [ "$PLANNER" = 1 ]; then
    echo "- build orbyn-engine:staging and orbyn-planner-web:staging"
    echo "- start postgres, apply the migrations, start the server (127.0.0.1:$server_port), the worker and the planner (127.0.0.1:$planner_port)"
  else
    echo "- build orbyn-engine:staging"
    echo "- start postgres, apply the migrations, start the server (127.0.0.1:$server_port) and the worker"
  fi
  if [ -n "$internal_addr" ]; then echo "- internal listener enabled on $internal_addr (authenticated via ORBYN_INTERNAL_TOKEN)"; fi
  if [ -n "$tunnel_token" ]; then echo "- start or update the Cloudflare tunnel (routes: docs/staging.md)"; else echo "- no tunnel (CLOUDFLARE_TUNNEL_TOKEN is empty)"; fi
  if [ "$SMOKE" = 1 ]; then echo "- start the smoke profile: key service, two witnesses, SoftHSM"; fi
  if [ "$PLANNER" = 1 ]; then
    echo "- check http://127.0.0.1:$server_port/health and http://127.0.0.1:$planner_port/healthz"
  else
    echo "- check http://127.0.0.1:$server_port/health"
  fi
  echo
  dc config --quiet && echo "compose.staging.yaml + $ENV_FILE: valid"
  exit 0
fi

# ---------------------------------------------------------------------------
# 2. Code and images. Built first, so a failed build leaves everything as it was.
if [ "$PULL" = 1 ]; then
  log "Pulling the latest code"
  git pull --ff-only
  [ "$PLANNER" = 0 ] || git -C "$planner_dir" pull --ff-only
fi
check_mail
GIT_SHA=$(git rev-parse --short HEAD 2>/dev/null || echo dev)
if [ "$PLANNER" = 1 ]; then
  PLANNER_GIT_SHA=$(git -C "$planner_dir" rev-parse --short HEAD 2>/dev/null || echo dev)
  export PLANNER_GIT_SHA
  log "Building the engine $GIT_SHA and the planner $PLANNER_GIT_SHA"
  dc build migrate planner
else
  log "Building the engine $GIT_SHA"
  dc build migrate
fi
[ "$SMOKE" = 0 ] || dc build ks-setup

# ---------------------------------------------------------------------------
# 3. Database, migrations, the stack
log "Starting Postgres and applying the migrations"
dc up -d --wait postgres
dc run --rm migrate
if [ "$PLANNER" = 1 ]; then
  log "Starting the server, the worker and the planner"
  dc up -d --wait server worker planner
else
  log "Starting the server and the worker"
  dc up -d --wait server worker
fi

if [ "$SMOKE" = 1 ]; then
  log "Starting the key service smoke profile"
  dc up -d --wait keyservice witness-1 witness-2
fi

# ---------------------------------------------------------------------------
# 4. The tunnel
if [ -n "$tunnel_token" ]; then
  log "Starting the Cloudflare tunnel"
  dc pull -q cloudflared || warn "couldn't pull the cloudflared image; using the one already here"
  dc up -d --wait --no-deps cloudflared
fi

log "Removing dangling image layers"
docker image prune -f | tail -1

# ---------------------------------------------------------------------------
# 5. Check
log "Checking the stack"
ok=1
if curl -fsS --max-time 10 "http://127.0.0.1:$server_port/health" >/dev/null 2>&1; then
  echo "Server answers on 127.0.0.1:$server_port"
else
  warn "http://127.0.0.1:$server_port/health did not answer."; ok=0
fi
if [ "$PLANNER" = 1 ]; then
  if curl -fsS --max-time 10 "http://127.0.0.1:$planner_port/healthz" >/dev/null 2>&1; then
    echo "Planner answers on 127.0.0.1:$planner_port"
  else
    warn "http://127.0.0.1:$planner_port/healthz did not answer."; ok=0
  fi
fi
dc ps
if [ "$ok" = 1 ]; then
  if [ "$PLANNER" = 1 ]; then
    log "Deployed engine $GIT_SHA, planner $PLANNER_GIT_SHA"
  else
    log "Deployed engine $GIT_SHA"
  fi
else
  die "deployed, but a check failed (see above); logs: docker compose --env-file $ENV_FILE -f compose.staging.yaml logs"
fi
