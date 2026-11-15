# AUR packages

| Package | Builds | Installs |
|---|---|---|
| `validity-rs` | this repository at tag `v$pkgver` | `validityd`, the `validity-*` tools, `validity-setup`, `validity-pam-setup`, `validity-fetch-firmware`, the systemd unit and D-Bus files |
| `fprintd-clients` | fprintd 1.94.5 from freedesktop GitLab (signed tag) | `pam_fprintd.so`, `fprintd-{enroll,verify,list,delete}`, the polkit actions; no daemon, no libfprint at runtime |

`validity-rs` depends on `fprintd-clients`, so an AUR helper installs both:

```sh
paru -S validity-rs        # or: yay -S validity-rs
validity-setup             # firmware, calibration, enrollment, sudo/lock screen
```

## Publishing (once)

1. Publish this repository (e.g. GitHub) and tag the release: `git tag v0.1.0 && git push --tags`.
2. In `validity-rs/PKGBUILD` set `_owner` and both `Maintainer` lines (also in
   `fprintd-clients/PKGBUILD`), then regenerate: `makepkg --printsrcinfo > .SRCINFO` in each.
3. Test from a clean chroot if possible: `extra-x86_64-build` (devtools), or at least `makepkg -f`.
4. With an AUR account and SSH key, for each package:

   ```sh
   git clone ssh://aur@aur.archlinux.org/validity-rs.git aur-validity-rs
   cp packaging/aur/validity-rs/{PKGBUILD,validity-rs.install,.SRCINFO} aur-validity-rs/
   cd aur-validity-rs && git add -A && git commit -m "Initial import: 0.1.0" && git push
   ```

   and the same for `fprintd-clients` (`PKGBUILD`, `.SRCINFO`).

On each release: bump `pkgver` (reset `pkgrel=1`), tag, regenerate `.SRCINFO`, push.
`fprintd-clients` needs its users to import the fprintd maintainer's key once
(`gpg --recv-keys D4C501DA48EB797A081750939449C2F50996635F`); mention it in the AUR comments.
