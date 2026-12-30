#!/usr/bin/env bash
set -euo pipefail

# Atomic release activation and retention pruning for ci-router on a Linux VPS.
# Expects staged binary at /opt/ci-router/tmp/ci-router and deploy templates in /opt/ci-router/tmp/deploy/.
release_id="${1:?Release ID (YYYYMMDD-HHMMSS) is required}"
[[ "$release_id" =~ ^[0-9]{8}-[0-9]{6}$ ]] || { echo "Invalid release ID: $release_id" >&2; exit 2; }

CI_ROUTER_DOMAIN="${CI_ROUTER_DOMAIN:-ci.example.com}"
CI_ROUTER_NGINX_SITE="${CI_ROUTER_NGINX_SITE:-ci-router}"
CI_ROUTER_TLS_CERT="${CI_ROUTER_TLS_CERT:-/etc/ssl/certs/ci-router.crt}"
CI_ROUTER_TLS_KEY="${CI_ROUTER_TLS_KEY:-/etc/ssl/private/ci-router.key}"

if [[ ! "$CI_ROUTER_DOMAIN" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ||
      ! "$CI_ROUTER_NGINX_SITE" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ||
      ! "$CI_ROUTER_TLS_CERT" =~ ^/[a-zA-Z0-9./_-]+$ ||
      ! "$CI_ROUTER_TLS_KEY" =~ ^/[a-zA-Z0-9./_-]+$ ]]; then
  echo "Invalid domain, Nginx site name or TLS path" >&2
  exit 2
fi

keep_releases="${CI_ROUTER_KEEP_RELEASES:-3}"
dry_run="${CI_ROUTER_PRUNE_DRY_RUN:-0}"

# Refuse deploy if root filesystem has less than 5 GiB free.
avail_kb="$(df -Pk / | awk 'NR==2 { print $4 }')"
if (( avail_kb < 5 * 1024 * 1024 )); then
  echo "Refusing deploy: less than 5 GiB free on / (${avail_kb} KiB available)" >&2
  exit 1
fi

staged_bin="/opt/ci-router/tmp/ci-router"
staged_deploy="/opt/ci-router/tmp/deploy"
[[ -x "$staged_bin" ]] || { echo "Missing executable staged binary: $staged_bin" >&2; exit 1; }

release="/opt/ci-router/releases/$release_id"
[[ ! -e "$release" ]] || { echo "Release already exists: $release" >&2; exit 1; }

install -d -m 0755 /opt/ci-router/releases /opt/ci-router/tmp
install -d -m 0755 "$release"
install -m 0755 "$staged_bin" "$release/ci-router"
chown -R root:root "$release"

# Bootstrap a self-signed origin only for the default, unused paths.
if [[ "$CI_ROUTER_TLS_KEY" == /etc/ssl/private/ci-router.key &&
      "$CI_ROUTER_TLS_CERT" == /etc/ssl/certs/ci-router.crt &&
      ! -e "$CI_ROUTER_TLS_KEY" && ! -e "$CI_ROUTER_TLS_CERT" ]]; then
  (
    umask 077
    openssl req -x509 -nodes -newkey rsa:2048 -sha256 -days 3650 \
      -keyout "$CI_ROUTER_TLS_KEY" -out "$CI_ROUTER_TLS_CERT" \
      -subj "/CN=$CI_ROUTER_DOMAIN" -addext "subjectAltName=DNS:$CI_ROUTER_DOMAIN"
  )
  chmod 0600 "$CI_ROUTER_TLS_KEY"
  chmod 0644 "$CI_ROUTER_TLS_CERT"
fi

if [[ -d "$staged_deploy" ]]; then
  install -m 0644 "$staged_deploy/ci-router-broker.service" /etc/systemd/system/ci-router-broker.service
  install -m 0644 "$staged_deploy/ci-router-worker.service" /etc/systemd/system/ci-router-worker.service
  site="/etc/nginx/sites-available/$CI_ROUTER_NGINX_SITE"
  sed -e "s|ci\\.example\\.com|$CI_ROUTER_DOMAIN|g" \
      -e "s|/etc/ssl/certs/ci-router\\.crt|$CI_ROUTER_TLS_CERT|g" \
      -e "s|/etc/ssl/private/ci-router\\.key|$CI_ROUTER_TLS_KEY|g" \
      "$staged_deploy/nginx-ci-router.conf" > "$staged_deploy/site.conf"
  install -m 0644 "$staged_deploy/site.conf" "$site"
  ln -sfn "$site" "/etc/nginx/sites-enabled/$CI_ROUTER_NGINX_SITE"
fi

systemctl daemon-reload
nginx -t
systemctl reload nginx
ln -s "$release" "/opt/ci-router/tmp/current-$release_id"
mv -Tf "/opt/ci-router/tmp/current-$release_id" /opt/ci-router/current
systemctl enable ci-router-broker ci-router-worker
systemctl restart ci-router-broker
curl --retry 8 --retry-connrefused --retry-delay 1 --fail --silent http://127.0.0.1:43874/health >/dev/null
systemctl restart ci-router-worker

# Verify direct origin request without auth returns 401 while /health returns 200.
unauth_code="$(curl --silent --output /dev/null --write-out '%{http_code}' http://127.0.0.1:43874/api/snapshot)"
if [[ "$unauth_code" != "401" ]]; then
  echo "Unexpected unauthenticated /api/snapshot status: $unauth_code (expected 401)" >&2
  exit 1
fi

# Clean staged upload temp directory after healthy activation.
rm -rf /opt/ci-router/tmp/ci-router /opt/ci-router/tmp/deploy

# Prune old release directories (keep live symlink target plus newest N-1 rollback releases).
live_target="$(readlink -f /opt/ci-router/current)"
mapfile -t releases < <(find /opt/ci-router/releases -mindepth 1 -maxdepth 1 -type d -regextype posix-extended -regex '.*/[0-9]{8}-[0-9]{6}' | sort -r)
kept=0
for dir in "${releases[@]}"; do
  if [[ "$dir" == "$live_target" ]] || (( kept < keep_releases )); then
    kept=$((kept + 1))
    continue
  fi
  if [[ "$dry_run" == "1" ]]; then
    echo "[dry-run] would prune $dir"
  else
    rm -rf -- "$dir"
  fi
done

# Cap shared Cargo build cache at 2.5 GiB so VPS root disk never fills up.
if [[ -d /opt/ci-router/build-cache ]]; then
  cache_kb="$(du -sk /opt/ci-router/build-cache | awk '{ print $1 }')"
  if (( cache_kb > 2560 * 1024 )); then
    if [[ "$dry_run" == "1" ]]; then
      echo "[dry-run] would prune /opt/ci-router/build-cache (${cache_kb} KiB)"
    else
      rm -rf /opt/ci-router/build-cache
    fi
  fi
fi

printf 'Activated release: %s\n' "$release"
