# Security Policy

## Supported Versions

Only the latest `0.1.x` snapshot on the default branch receives security fixes.

## Reporting a Vulnerability

Please do **not** open a public issue for security problems. Use GitHub's private
vulnerability reporting ("Security" tab → "Report a vulnerability") on the repository, or contact the
maintainers privately once a repository contact is published. Include reproduction steps, affected
component, impact, and any proof-of-concept details.

## Security Model and Deployment Warnings

- This project is designed for a **trusted private network**.
- The shared-pool API (`/api/pool/*`) and public image facade (`/v1/images/*`) are intentionally
  unauthenticated. They can consume generation quota and read/cancel generation state. Anyone who can reach
  the controller can use them.
- `FLEET_ALLOW_DEV_HEADERS=true` allows `x-employee-email` / `x-employee-role` header impersonation. Keep it
  `false` outside localhost-only development.
- Reference-image URL fetching in `/v1/images/generations` is server-side (SSRF-capable by design for trusted
  callers). Add network egress controls or an allow-list before exposing it to untrusted users.
- The worker containers hold CLI/account credentials and tool permissions. Run them with least privilege and
  backing-volume isolation; do not reuse personal or production credentials in shared environments.
- Keep `.env`, `configs/employees.yaml`, `data/fleet.db`, `data/assets/` and `data/backups/` private. They are
  gitignored and excluded from Docker build contexts; generated decrypted/plain reference images are stored
  only in temporary worker paths and cleaned up after jobs.
- Rotate HMAC/JWT/worker tokens immediately if a deployment's `.env` or roster file was exposed.

See the Security & Responsible Use section of [README.md](README.md) for third-party terms/trademark notes.
