// Copyright (c) 2026 AngelToms
// SPDX-License-Identifier: Apache-2.0

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "decrypt_jiagu.h"

int main() {
	
	const char* file = "libjiagu.so";
    const char* ofile = "libjiagu_recovery.so";
    const char* nfile = "libjiagu.so.recovery.out";
	const char* pkgname = "xxxxx";
	
    int ret = decode_so(file,
                        ofile,
                        0x24460,
                        0x93b49);
    if (ret != 0) {
        perror("decode so fail");
    }

#if 0
    recover_out_so_section(file, nfile);
    first_decode(file, pkgname);
#endif
	
	return 0;
}