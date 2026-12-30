# Phase 12 — Ubuntu and Windows packaging

## Goal
Make Sentinel installable, startable, upgradeable, and removable on both operating systems.

## Ubuntu
- Build release binary for target architecture.
- Create systemd unit running as a dedicated unprivileged user where feasible.
- Use explicit state/config/report directories with restrictive permissions.
- Provide `.deb` packaging if justified; otherwise begin with a signed tarball and installer script.
- Do not grant broad capabilities by default.
- Provide uninstall that preserves data unless user explicitly requests removal.

## Windows
- Build release `.exe` for supported architecture.
- Install as a Windows service using a maintained service wrapper or Windows service integration.
- Run with least-privilege service identity.
- Store data/config under appropriate ProgramData paths with ACLs.
- Provide signed installer when release infrastructure is available.
- Provide clean uninstall and upgrade path.

## Service behaviour
- Restart on failure with bounded policy.
- Log to OS-native logging and rotating local files.
- Handle stop signals and service shutdown.
- No hidden startup persistence; service installation must be explicit and documented.

## Acceptance criteria
- Install, start, stop, upgrade, uninstall tested on clean VMs.
- Data retention on uninstall is explicit.
- Service runs with least privilege.
- Service status and logs are documented.
