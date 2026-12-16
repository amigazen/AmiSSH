# AmiSSH

A small SSH-2 client for AmigaOS 3.x on a 68020 or better, with
the protocol core in **amissh.library** for SSH, SCP and SFTP clients. It is
built with AC and uses the Mbed TLS 4.3 crypto from the AmiTLS tree. See
[DESIGN.md](DESIGN.md) and [TODO.md](TODO.md) section 6. Licensed under
Apache-2.0; see [LICENSE.md](LICENSE.md).

```
make -C Source -f makefile.ac standalone   # SSH — static core + crypto (default)
make -C Source -f makefile.ac library      # amissh.library
make -C Source -f makefile.ac wired        # SSH-amissh — CLI via OpenLibrary(amissh)
make -C Source -f makefile.ac all          # all three
python3 scripts/lib_emu_test.py            # library API on m68krun + host sshd
```

| Binary | Links | Needs at runtime |
|---|---|---|
| `SSH` | core + Mbed TLS statically | bsdsocket |
| `SSH-amissh` | UI / VT / TCP connect only | bsdsocket + `amissh.library` |
| `amissh.library` | core + Mbed TLS | dos.library |

## Usage (Amiga)

```
SSH DEST/A,P=PORT=-P/K/N,L=USER/K,I=IDENTITY/K,T=TERM/K,K=KNOWNHOSTS/K,V=VERBOSE/S,REV=REVERSE/S,CMD/F
```

```
SSH user@host.example.com          interactive shell in this Shell window
SSH host P=2222 V                 another port, verbose protocol log
SSH host -p 2222                  same (-P/-p, P= and PORT= are all accepted)
SSH user@host:2222                 same (host:port and [v6]:port also work)
SSH host REV                      reverse video (SGR 7 as the SGR 0 default)
SSH host CMD uname -a             run one command, output to stdout
```

- **User name:** `user@host`, `USER=name`, or the `USER` (or `LOGNAME`)
  environment variable.
- **Keys:** `I=file`, or else `ENVARC:ssh/id_ecdsa` and `ENVARC:ssh/id_rsa`
  if they exist. Keys must be unencrypted `openssh-key-v1` files (what
  `ssh-keygen -t ecdsa` or `-t rsa` writes without a passphrase).
- **Host keys:** `ENVARC:ssh/known_hosts`, in OpenSSH format. Hashed
  `|1|...` entries are read too, so a file copied from Unix works. For an
  unknown host, SSH shows the SHA256 fingerprint and asks before adding it.
  A changed key is refused.
- **Authentication order:** public key, then keyboard-interactive, then
  password.
- **In a session:** Ctrl-C goes to the remote side. Type `~.` at the start of
  a line to disconnect. Ctrl-C, Ctrl-D and Ctrl-E are sent to the remote
  (CON: delivers them as break signals, not bytes). Ctrl-F hangs up locally.
  The window close gadget (and Ctrl-\\) ends the session and returns to the
  Shell; the window stays open. Zoom and size gadgets re-query the window
  and send `window-change`. Right-Amiga-V pastes `clipboard.device` FTXT.
  OSC 52 copies into the clip. When the remote enables xterm mouse
  tracking, the console reports `RAWMOUSE` and the filter turns that
  into X10 or SGR 1006 reports.
  Reverse video is skipped on AUX/serial consoles. Backspace sends
  DEL and Del sends `ESC[3~`. Shift+cursor keys send Page Up/Down and
  Home/End. F1-F10 send xterm codes, and Help sends `ESC[28~`.
- **Keyboard:** the console does the key mapping. In raw mode CON: converts
  each key through the keymap of the Shell's window (Input preferences), so
  `@`, dead keys and AltGr-style characters arrive as Latin-1 bytes. SSH
  only converts those to UTF-8 for the remote and sends cursor and function
  keys as xterm codes. A wrong character on a key is a keymap setting, not
  an SSH setting.
- **Console quirks:** console.device erases only to the end of line or
  display, so the filter builds `CSI 1K`, `2K`, `1J` and `2J` itself. This
  works in plain CON: and in ViNCEd.
- **Reverse:** `REV` sets text pen 0 on cell pen 1 (`CSI 41;30m`), window
  background pen 1 (`CSI >1m`), homes and erases so the whole window fills,
  then records that as the default with `CSI s` (aSDSS). The session
  restores pens 1-on-0 on exit. Use this when the Shell is dark-on-light
  and the remote assumes a dark terminal.

## What works (v0.1)

| Area | Supported |
|---|---|
| Key exchange | curve25519-sha256 (+ @libssh.org), ecdh-sha2-nistp256, strict KEX (Terrapin fix), rekeying started by the server |
| Host keys | ecdsa-sha2-nistp256, rsa-sha2-512, rsa-sha2-256 |
| Ciphers | aes128-gcm@openssh.com, aes256-gcm@openssh.com |
| User auth | publickey (ECDSA P-256, RSA), keyboard-interactive, password |
| Session | shell with pty-req (window size, resize events), exec, exit status |
| Terminal | xterm-to-Amiga-console filter: UTF-8 to Latin-1, line drawing, colour mapping, DECSTBM, cursor save/restore, VPA, OSC 52, xterm mouse; see `Source/term/vtfilter.c` for the list |

Not yet (DESIGN.md milestones 6 and 7): Ed25519 keys (host and user),
passphrase-protected keys, aes-ctr with ETM MACs, zlib, SFTP.

## Layout

```
Source/core/           protocol: buf, transport (KEX, packets), auth, channel, hostkeys, keyfile
Source/crypto/         ssh_crypto.h (the only crypto interface) over PSA; Mbed TLS config
Source/include/        public API headers used by the in-tree build (libraries/, proto/, …)
Source/mbedtls_port/   Amiga platform port + vendor_mbedtls.py
Source/third_party/mbedtls/  vendored Mbed TLS crypto (Apache-2.0 option)
Source/term/           vtfilter.c: xterm output -> Amiga console, Amiga keys -> xterm
Source/plat/           plat_amiga.c, plat_posix.c, plat_hostnet.c, amissh_start.s, …
SDK/Include_H/         published copy of the same public headers for external consumers
```

Mbed TLS is vendored under `Source/third_party/mbedtls/` (refresh with
`python3 Source/mbedtls_port/vendor_mbedtls.py` from the ToolChain `mbedtls`
tree). AmiSSH's configuration is `Source/crypto/crypto-config-amissh.h`.
The Amiga build uses `Source/mbedtls_port/` for entropy, time, allocator,
libc shim, StackSwap and the 68020 bignum kernels.

## Building

**Amiga (or a host cross build).** Needs AC, A68k and ALink:

```
cd Source
make -f makefile.ac            ; on the Amiga (ACDIR:, NETINCLUDE:, AMITLS=)
make -f makefile.ac HOST=1     # cross build on macOS with github/TCC's host tools
```

This writes `Source/obj-ac68020/SSH`, about 221 KB. CPU=68030/68040/68060 also work;
68000 is refused.

**macOS test build.** This uses the native C compiler and needs no Amiga:

```
make -C Source -f Makefile.host   # Source/obj-host/amissh [-v] [-n] [-p port] [-l user] [-i key] [-k known_hosts] host [cmd]
```

## Tests

```
sh scripts/host_test.sh        # 12 interop cases against a private OpenSSH sshd
sh scripts/pty_test.sh         # interactive shell through a pty, ~. escape
python3 scripts/emu_test.py    # the AC-compiled 68020 code on m68krun against sshd
cc -std=c89 -o Source/obj-host/vt_test tests/vt_test.c Source/term/vtfilter.c && Source/obj-host/vt_test
cc -std=c89 -o Source/obj-host/dest_test tests/dest_test.c && Source/obj-host/dest_test
```

Both server tests start `/usr/sbin/sshd` as the current user on a high
port, with throwaway host keys and user keys. Nothing is installed.

The emulator test builds a far-code object set in `Source/obj-emu68020`. It
replaces the AmigaOS front end with `plat_hostnet.c` and runs whole sessions
on the emulated 68020. Measured cycle counts for a complete session
(connect, KEX, host key check, publickey auth, one command):

| Case | 68020 cycles |
|---|---|
| curve25519, ECDSA host key, ECDSA user key | 242 M |
| ecdh-nistp256, RSA-2048 host key, RSA-2048 user key | 1,011 M |

At 14 MHz that is about 17 s and 72 s. Most of the RSA case is signing with
the 2048-bit user key. ECDSA user keys are much faster on an Amiga.
