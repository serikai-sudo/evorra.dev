# deploy/docker

Placeholder (step 0). Production container images for `apps/api` and `apps/control-plane` land here.

Constraints for the implementation step:

- Air-gapped: images are built from a pre-fetched pnpm store / offline mirror, no network at runtime.
- Base images pinned by digest; non-root user; read-only root filesystem.
- No secrets baked into images: configuration only via environment / mounted secrets.

Local development Postgres is **not** here: see `packages/db/docker-compose.yml`.
