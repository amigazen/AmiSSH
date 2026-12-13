/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * con_clip.h - clipboard.device FTXT paste for the Amiga SSH front ends.
 */
#ifndef SSH_CON_CLIP_H
#define SSH_CON_CLIP_H

typedef int (*con_clip_emit_fn)(void *ctx, const unsigned char *p,
                                unsigned long n);

/* Read unit 0 as IFF FTXT (CHRS) or raw bytes.  Latin-1 becomes UTF-8,
 * LF becomes CR.  Returns 0 if empty or no device, else the emit result. */
int con_clip_paste(con_clip_emit_fn emit, void *ctx);

/* Write p as IFF FORM FTXT CHRS.  UTF-8 becomes Latin-1; bytes that
 * will not fit are dropped.  Empty p still replaces the clip. */
void con_clip_set(const unsigned char *p, unsigned long n);

/* Pens on the console's screen: 8, 4 or 2.  8 if there is no window. */
int con_screen_pens(void);

#endif
