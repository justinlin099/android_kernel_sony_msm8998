/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __EROFS_LZ4_DECODER_H
#define __EROFS_LZ4_DECODER_H

int erofs_lz4_decompress(const char *src, char *dst, int compressed_size,
                         int dst_capacity);
int erofs_lz4_decompress_partial(const char *src, char *dst, int compressed_size,
                                 int output_size, int dst_capacity);

#endif
