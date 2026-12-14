# A Debian box for test_bitwarden_install_e2e.py: systemd as PID 1, a chief
# user with no sudo, and a stranger.
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
    systemd systemd-sysv python3 python3-venv nodejs npm sudo ca-certificates
# The container runs privileged, so these would act on the HOST: gettys and
# logind take its terminals, the rest change its kernel or its devices.
RUN systemctl mask getty.target getty@.service serial-getty@.service \
    console-getty.service autovt@.service systemd-logind.service \
    systemd-vconsole-setup.service systemd-sysctl.service \
    systemd-modules-load.service systemd-binfmt.service \
    proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount \
    sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount \
    systemd-udevd.service systemd-udev-trigger.service systemd-pstore.service \
    systemd-remount-fs.service fstrim.timer e2scrub_all.timer
RUN useradd -m chief && useradd -m stranger
CMD ["/sbin/init"]
