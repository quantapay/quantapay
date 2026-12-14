#!/bin/sh
set -eu

REPO_ROOT="$(git rev-parse --show-toplevel)"
HOOK_PATH="${REPO_ROOT}/.git/hooks/pre-push"

cat > "${HOOK_PATH}" <<'EOF'
#!/bin/sh
set -eu

zero="0000000000000000000000000000000000000000"
needs_audit=0

while read -r _local_ref local_sha _remote_ref remote_sha; do
  [ -z "${local_sha:-}" ] && continue
  [ "${local_sha}" = "${zero}" ] && continue
  if [ "${remote_sha}" = "${zero}" ]; then
    changed="$(git diff-tree --no-commit-id --name-only -r "${local_sha}")"
  else
    changed="$(git diff --name-only "${remote_sha}..${local_sha}")"
  fi
  if printf '%s\n' "${changed}" | grep -Eq '^(site/|wallet-web/|pkg/node/web/|scripts/visual_audit\.py|\.github/workflows/ci\.yml)'; then
    needs_audit=1
  fi
done

if [ "${needs_audit}" -eq 1 ]; then
  echo "[pre-push] Web/UI changes detected — running headless visual_audit.py (with Mac wide-font simulation)..."
  if command -v python3 >/dev/null 2>&1; then
    exec python3 scripts/visual_audit.py
  else
    exec python scripts/visual_audit.py
  fi
fi
EOF

chmod +x "${HOOK_PATH}"
echo "Installed pre-push visual audit hook -> ${HOOK_PATH}"
