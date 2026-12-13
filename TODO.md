# AmiSSH: next steps

State on 2026-12-12: milestones 0-3 are done, with most of 4 and part of
5 (see README.md). The protocol has been tested on macOS against OpenSSH
10.5, and the AC-compiled 68020 code has run whole sessions on m68krun. It
has **not** run on a real Amiga or in UAE yet.

The order below is the suggested order of work. Items marked **(design)**
need a decision before code is written.

---

## 1. First run on an Amiga (blocking everything else)

- [ ] Run `Source/obj-ac68020/SSH` in UAE (68020+, Roadshow or AmiTCP), then on
      one real 68030. Check:
  - [ ] ReadArgs, `user@host`, the `USER` fallback, and the `P=`/`I=`/`K=`
        options.
  - [ ] That 96 KB StackSwap stack is enough. Measure the peak with a
        filled stack, then check it again with an RSA-4096 host key.
  - [ ] The async console read (ACTION_READ packet) together with
        WaitSelect: no lost keys, and the `CSI 6n` trick ends the pending
        read on exit.
  - [ ] The window-size query (`CSI 0 SP q`), raw events (`CSI 11;12;13;21{`:
        close, size, refresh, zoom), and `window-change` reaching the server.
  - [ ] Raw mode is always restored, including on error paths and Ctrl-F.
  - [ ] known_hosts: `ENVARC:ssh` is created on first use, and an
        appended line can be read by OpenSSH.
  - [ ] The entropy source (AmiTLS EClock jitter) works under UAE (JIT or
        not) and on hardware.
- [ ] Measure a real login time on a 68020, 68030 and 68060, and record it
      in README.md.
- [ ] Rebuild AmiTLS and amihttp with the fixed AC `va_start`, and rerun
      `mbedtls_tls_test.py`. This is not AmiSSH work, but it was found
      here.

## 2. Finish v1 (milestone 5)

- [ ] **Keepalive:** `ServerAliveInterval` (a `keepalive@openssh.com`
      global request with want-reply), using the WaitSelect timeout.
- [ ] **Config file:** read `ENVARC:ssh/config` (`Host`, `HostName`,
      `Port`, `User`, `IdentityFile`, `ServerAliveInterval`,
      `HostKeyAlgorithms`) with OpenSSH-style first match wins.
- [ ] **Copy known_hosts writes to `ENV:ssh/`** as well (DESIGN section 7).
      Today they go to `ENVARC:` only.
- [ ] **EXT_INFO:** parse `server-sig-algs` and pick rsa-sha2-512, then
      rsa-sha2-256, for RSA user keys. Fall back cleanly on old servers.
      Today rsa-sha2-512 is assumed.
- [ ] **Publickey query first:** send the request without a signature, and
      sign only after `PK_OK` (msg 60). This saves an RSA sign (seconds on
      a 68020) for every key the server would refuse.
- [ ] **Password and keyboard-interactive:** test them. The non-root test
      sshd can't check passwords, so add a test server that can: a Docker
      OpenSSH image, or a tiny scripted server in Python if Docker is not
      available.
- [ ] **Separate stderr:** use `pr_CES` (V36+ process error stream) when
      it is set, else the console as now.
- [ ] **Pipes and redirection with `CMD`:** check that the remote output
      is binary-clean to a file (`SSH host CMD cat file >RAM:x`), and
      forward stdin when it is not the console. Today `CMD` sends EOF at
      once.
- [ ] **Exit codes:** map the remote exit status to AmigaDOS return codes
      (0 → 0, 1-9 → 5/WARN, otherwise 10/ERROR?), set `IoErr`, and
      document it.
- [ ] **Interop:** test against Dropbear (common on routers and NAS boxes,
      with different defaults) and an older OpenSSH (7.x, which has no
      strict KEX).
- [ ] **Version and installer:** set `$VER` from one place; add a
      readme/install note for `ENVARC:ssh`.

## 3. Performance (decides whether this is usable on a 68020)

Measured on m68krun (68020, cycles for a whole session): curve25519 with
an ECDSA host key and ECDSA user key took 242 M; ecdh-nistp256 with RSA
keys took 1,011 M. At 14 MHz that is about 17 s and 72 s.

- [ ] Profile each phase with `M68KRUN_PROFILE` (X25519, ECDSA verify,
      ECDSA sign, RSA sign/verify, hashing) and write the breakdown here.
- [ ] Check that X25519 uses the AmiTLS asm bignum kernels (Montgomery
      ladder over `mpi_core_*`). A dedicated 25.5-bit-limb curve25519 in
      C or asm (as in Monocypher or TweetNaCl) may be several times
      faster on 68k than the generic bignum.
- [ ] Use a P-256 fixed-base comb or a precomputed table for ECDSA signing
      (the AmiTLS `ecp` options).
- [ ] Measure AES-GCM bulk throughput in KB/s on a 68020/030. If GHASH
      dominates, add an asm GHASH using 4-bit tables (as AmiTLS did for
      bignum).
- [ ] Order host-key algorithms by CPU speed (DESIGN section 3: prefer
      rsa-sha2 verify on slow CPUs; RSA verify is cheap).
- [ ] Add an `SSHBench` tool (milestone 0 deliverable, still missing): a
      timing for each primitive on the real machine.

## 4. Milestone 6

- [ ] **Ed25519** (host and user keys). Monocypher or orlp/ed25519, built
      with AC (needs 64-bit arithmetic, which AC has) and tested against
      RFC 8032 vectors on m68krun. Most users' keys are Ed25519 today, so
      this matters more than the rest of this list.
- [ ] **Passphrase-protected keys:** `bcrypt_pbkdf` (Blowfish) plus
      `aes256-ctr`, and a passphrase prompt with echo off.
- [ ] **aes128/256-ctr** with `hmac-sha2-256-etm@openssh.com`: needs
      `PSA_WANT_ALG_CTR` in `crypto-config-amissh.h`, and ETM framing in
      `packet` (the length stays in clear, the MAC covers the ciphertext).
- [ ] **`zlib@openssh.com`** through z.library, opened only when
      negotiated.
- [ ] **`mlkem768x25519-sha256`** (post-quantum hybrid), only if a target
      server ever needs it. curve25519 is still accepted by OpenSSH 10.

## 5. Terminal

- [x] **DECSTBM scroll regions:** emulate them with `CUP top; DL` plus
      `CUP bottom; IL` (DESIGN 6.1). vim, less and tmux need this.
- [x] **Save and restore the cursor** (`ESC 7/8`, `CSI s/u`), and **VPA**
      (`CSI d`). Cursor tracking in the filter; `CSI s` is swallowed
      (Amiga aSDSS).
- [ ] **Window title:** OSC 0/2 to `SetWindowTitles` (skipped).
- [x] **Pens:** 4-colour Workbench screens. Map colours 30-37 to the pens
      that exist, and keep text readable on the default grey. Depth from
      a one-shot `ACTION_DISK_INFO` / `ACTION_UNDISK_INFO`.
- [x] **OSC 52** clipboard write via `clipboard.device` (FTXT CHRS).
- [x] **xterm mouse** (`CSI ?9/1000/1002/1003/1006`): `aSRE` class 2/4,
      `IECLASS_RAWMOUSE` to X10 or SGR 1006.
- [ ] **(design) A cell-grid emulator** (DESIGN, milestone 7) as a
      replacement for the filter. Decide after vim/less/top have been
      tried on real hardware.

## 6. Shared library architecture: amissh.library (design)

**Goal:** one SSH implementation used by several programs: the `SSH`
terminal client, `SCP`, `SFTP`, and later an `SFTP:` file system handler
and other applications (backup tools, editors, AWeb). This is option D
from DESIGN section 2, now that there is more than one user.

### 6.1 What goes into the library

```
amissh.library
  transport + KEX + auth + channel multiplexing       (Source/core, made re-entrant)
  crypto: Mbed TLS statically linked, behind ssh_crypto.h
  known_hosts + key files + config parsing            (shared policy)
  NOT: the terminal filter, console code, UI           (stay in SSH)
```

**(design) Crypto:** link Mbed TLS statically inside amissh.library, as
amitls.library does, at roughly 200 KB. AmiSSH's module list is a full
subset of AmiTLS (~43 shared modules, ~225 KiB of crypto objects; AmiTLS
adds TLS/X.509/ChaCha). **Do not split an `amicrypto.library` for now** —
shared source tree is enough; a shared runtime lib costs versioning,
OpenLibrary graphs and config fights for little gain until a third
consumer appears or both libraries are routinely resident on tight RAM.

### 6.2 Core changes needed first (useful even without the library)

- [x] **Remove the globals.** `auth.c` has `static char methods[]`, and
      `plat_amiga.c` holds per-session state in globals. Everything must
      live in `struct ssh` or a per-opener structure.
- [x] **Multiple channels.** `channel.c` hard-codes `OUR_CHANNEL 0` and
      keeps channel state in `struct ssh`. Add a channel table with
      per-channel windows, EOF/close state, request queues and receive
      buffers.
- [x] **Non-blocking packet I/O.** Today `ssh_send_packet` blocks in
      `plat_send`, and KEX and auth use blocking reads. A library must not
      block a caller that is also waiting on its own signals. Turn
      transport/auth/KEX into state machines driven by "socket readable"
      and "socket writable" events, with an output queue and back-pressure.
      This is the largest single job.
- [x] **Callbacks instead of `plat_*` globals:** host key check, prompts,
      banner and log become hooks in the session (`struct Hook`s on the
      Amiga).

### 6.3 Library rules (learned from amitls.library)

- **Locking:** semaphores only; never `Forbid`/`Permit`/`Disable` (see
  amitls). One semaphore per session, plus a library semaphore only for
  shared state such as the known_hosts file.
- **Per-task resources:** `SocketBase` and errno belong to the calling
  task. Store them in each connection, never in the library base (the
  amitls/AWeb bug: tasks used each other's `SocketBase`).
- **Stack:** crypto runs on a per-connection StackSwap stack
  (`atls_stack_call`), so callers with 4 KB stacks work.
- **Build:** near code and near data, with `__SAVE_DS__` on every LVO and
  init/open/close/expunge. Copy AmiTLS's `makefile.ac`, and its
  `ExpungeLib` deferral while connections exist.
- **Waiting:** the library never waits on its own. It exposes the socket
  and lets the caller `WaitSelect` on it together with its own signals. An
  optional blocking convenience call can wrap that for simple tools.

### 6.4 API sketch (SFD; names provisional)

```
SshOpenA(struct TagItem *)            -> SSHSession*   host, port, user, hooks, known_hosts path, algorithms
SshConnect(SSHSession*)               -> LONG          version + KEX + host key check (may return SSHERR_WOULDBLOCK)
SshAuthA(SSHSession*, struct TagItem*) -> LONG         keys/agent, password hook, kbd-interactive hook
SshClose(SSHSession*)

SshChannelOpenA(SSHSession*, struct TagItem*) -> SSHChannel*  type session; pty/term/size; exec cmd | shell | subsystem "sftp"
SshChannelRead(SSHChannel*, APTR, LONG)       -> LONG   >0 data, 0 EOF, SSHERR_WOULDBLOCK
SshChannelReadExt(SSHChannel*, APTR, LONG)    -> LONG   stderr stream
SshChannelWrite(SSHChannel*, APTR, LONG)      -> LONG   partial writes allowed (window)
SshChannelSendEOF / SshChannelClose / SshChannelExitStatus
SshChannelWindowChange(SSHChannel*, cols, rows)

SshGetSocket(SSHSession*)             -> LONG          for the caller's WaitSelect
SshWantWrite(SSHSession*)             -> BOOL          output queued: also wait for writability
SshProcess(SSHSession*)               -> LONG          call after WaitSelect; runs KEX, dispatches packets
SshGetErrorString / SshHostKeyFingerprint / SshKnownHostsAdd
```

**(design) Event model:** the API above is pull-based (`SshProcess`, then
`Read` on each channel). The alternative is a per-session process that
signals the caller (simpler for callers, but adds tasks and message
ports). The suggestion is the pull model first, because it matches
bsdsocket and amitls. An `SFTP:` handler would run its own process
anyway.

### 6.5 Migration

1. [x] Refactor `Source/core` as in 6.2, keeping the static `SSH` and the
       host/emulator tests green throughout. The tests already cover KEX,
       rekey and auth.
2. [x] Add `Source/lib/` with the library skeleton (from AmiTLS), the SFD,
       autodocs and `proto`/`pragma`/`inline` headers, then an emulator
       test that calls the LVO stubs directly (m68krun cannot `LoadSeg` a
       library, so link the library objects as AmiTLS's tests do).
       Build with `make -C Source -f makefile.ac library`; emu API test:
       `python3 scripts/lib_emu_test.py`.
3. [x] Port `SSH` to the library. It becomes UI, terminal filter and
       keymap only.  Two builds: `make -C Source -f makefile.ac standalone`
       (static `SSH`) and `make -C Source -f makefile.ac wired` (`SSH-amissh`).
4. [x] Then `SFTP` and `SCP` (wired Amiga CLIs + host tools).

## 7. SFTP

The protocol is SFTP version 3 (draft-ietf-secsh-filexfer-02). This is what
OpenSSH implements, so nothing newer is needed. It runs on a session
channel with the `subsystem sftp` request, as length-prefixed packets with
request ids.

- [x] **`sftp.c` protocol layer** (portable helper linked into SFTP/SCP):
      `INIT`/`VERSION`, `OPEN`/`CLOSE`/`READ`/`WRITE`, `LSTAT`/`STAT`/
      `SETSTAT`, `OPENDIR`/`READDIR`, `REMOVE`/`MKDIR`/`RMDIR`,
      `REALPATH`, `RENAME`. Extensions still open.
- [ ] **Pipelining for throughput:** keep N reads or writes outstanding
      (OpenSSH uses 64 × 32 KB). On a 68030 the cipher is the limit, but
      without pipelining every request also pays the round trip. Tune N and
      the block size against the channel window (raise it above 64 KB for
      transfers).
- [ ] **Amiga mapping (design):**
  - [ ] **Paths:** Amiga `vol:dir/file` locally, POSIX remotely. Handle `/`
        and `:` in names, case-insensitive local matching, and the
        `.info` files (copy them as ordinary files).
  - [ ] **Attributes:** POSIX mode ↔ Amiga protection bits (rwed, plus
        the `s`, `p` and `a` bits, which have no POSIX equivalent), and
        mtime ↔ DateStamp (the Amiga epoch is 1978-01-01, the clock has
        no time zone; make the offset configurable). File comments have
        no SFTP equivalent: they could go in a sidecar or be dropped.
  - [ ] **Sizes:** SFTP uses 64-bit sizes and offsets. FFS/OS3 tops out at
        2 GB to 4 GB (with ExamineObject64/`ACTION_*64` where available).
        Refuse or warn instead of truncating.
  - [ ] **Text mode:** none. SFTP v3 is binary; leave end-of-line
        conversion to the user.
- [x] **The `SFTP` command:** interactive shell (`ls`, `cd`, `pwd`, `get`,
      `put`, `mkdir`, `rm`, `rmdir`, `rename`) plus `BATCH=` script mode.
      Progress / Ctrl-C still open. Host: `Source/obj-host/sftp`.
- [ ] **`SFTP:` file system handler:** a DOS handler process so
      `Dir SFTP:host/path` and Workbench windows work. It maps DOS packets
      to SFTP requests, caches attributes, and keeps one session per
      mounted host. This needs the non-blocking library and its own
      process. Do after `SSH:` (console) if both are planned — different
      packet sets.

## 8. SCP

Since OpenSSH 9.0, `scp` speaks SFTP by default. The old scp/rcp protocol
(`scp -t`/`scp -f` over an `exec` channel) is deprecated and has
filename-injection problems on the server side.

- [x] **`SCP` uses SFTP by default:** `RECURSIVE`/`PRESERVE`, `host:path`
      operands, built on sftp.c. Host: `Source/obj-host/scp`.
- [ ] **Legacy protocol only as a fallback** (`-O`, as in OpenSSH) for
      servers without the sftp subsystem: Dropbear without sftp-server,
      embedded devices. Implement `C`/`D`/`E`/`T` records with strict
      name checking: reject `/`, `..` and control characters in names the
      server sends.
- [x] **No remote-to-remote copies at first** (OpenSSH's `-3`).

## 9. `SSH:` console handler (AUX-style)

Outbound remote shell as a DOS *console* handler (same packet class as
`AUX:`, not a filesystem). Goal: `NewShell SSH:user@host/...` and
redirects over an SSH session channel.

- [ ] **(design) Open template** (AUX-like, slash-separated keywords), e.g.
      `SSH:user@host/PORT=22/IDENTITY=…/USER=…` plus mountlist defaults
      (`Host`, `Port`, `User`, `IdentityFile`, Device is N/A).
- [ ] **Packet set:** `ACTION_FINDINPUT` / `FINDOUTPUT` / `FINDUPDATE`,
      `ACTION_READ` / `WRITE`, `ACTION_WAIT_CHAR`, `ACTION_SCREEN_MODE`
      (raw/cooked ↔ remote pty), `ACTION_DISK_INFO`, `ACTION_END`,
      `ACTION_DIE`, `ACTION_IS_FILESYSTEM` (false). Map I/O to
      amissh.library channel read/write; wait with `WaitSelect` on
      `SshGetSocket` (pull model — handler must not block forever inside
      one packet).
- [ ] **Session lifecycle:** on FIND*, `SshOpen` → connect → auth →
      channel open with pty+shell (or `Command=` if we add it); on END,
      EOF/close/disconnect. Window-change when the local console size is
      known.
- [ ] **Auth from a handler:** password / kbd-interactive with no Shell
      window — prefer IdentityFile / agent; document interactive prompt
      limitations or a small requester/hook.
- [ ] **Mount entry + docs:** `EHandler`, stack size, GlobVec; AmigaGuide
      note that this is not `SFTP:` and not a replacement for AUX/serial.
- [ ] **Suggested order:** after SCP/SFTP CLI hardening; before `SFTP:`
      and well before sshd.

## 10. sshd (SSH server on the Amiga)

Feasible on OS3 + Roadshow, but a **separate product** from the client.
AmigaOS is not multi-user: treat access as “this machine / ambient user”
with a password or pubkey gate, not Unix accounts.

- [ ] **(design) Scope for v1:** listen on 22 (or configured port); host
      key (Ed25519/ECDSA); pubkey auth and/or a single password; one
      interactive shell session per connection; no forwarding, no
      agent-forwarding, no multiparty users. Optional later: `subsystem
      sftp` server, exec-only channels.
- [ ] **Server protocol** in core or a sibling: server KEX, host private
      key, verify client auth, accept *incoming* `CHANNEL_OPEN` /
      pty-req / shell / exec / subsystem. Today's core is client-only.
- [ ] **Process / console glue:** per-connection task (`CreateNewProc`);
      each shell channel needs a console endpoint (private handler or
      pipe) so a real `Shell` can run — inverted Pterm-style DOS packets.
- [ ] **Config + host keys:** e.g. `ENVARC:ssh/sshd_config`,
      `ENVARC:ssh/ssh_host_*`; generate host key on first start.
- [ ] **Resource limits:** few concurrent sessions on 68020/030; measure
      stack/RAM; document.
- [ ] **Do not start until** the client library, `SSH:` handler, and
      SCP/SFTP are solid. A minimal “shell only, pubkey only” subset is
      enough for a first inbound release.

## 11. Testing

- [ ] **Extend `host_test.sh` and `emu_test.py`** for each new feature, as
      now: real sshd on 127.0.0.1 for each case.
- [ ] **SFTP tests:** run the sshd's `Subsystem sftp internal-sftp`. Put
      and get files with random sizes (0, 1, 32767, 32768, 1 MB+1), check
      SHA-256 on both sides, and cover attributes, directories and error
      paths (permission denied, a missing file).
- [ ] **Library tests:** an emulator test that drives the library API
      through its LVOs, with several sessions and channels, and rekeying
      during a transfer.
- [ ] **Fuzzing:** run packet parsing, KEXINIT negotiation, SFTP replies,
      known_hosts and key-file parsing against libFuzzer on the host
      build. The core is portable, so this is cheap.
- [ ] **CI:** a script in this folder that runs every host and emulator
      test with one command.
