// Copyright (c) 2026 AngelToms
// SPDX-License-Identifier: Apache-2.0

// Author:AngelToms
// 运行正常的脚本：调用异或解密so文件(此时so文件是解压缩后的)
// frida -H localhost:1234 -F -l .\fs_decode_elf_section.js

/* 对应结构
struct elf_data
{
	const char* soname;
	uint32_t padding[0xd];
	int32_t phdr_num;
	struct Elf32_phdr* phdr;
	int32_t phdr_size;
	void* so_map_addr;
	int32_t so_map_size;
	void* so_map_fix_addr;
	int32_t flag;
	struct Elf32_Rel* rel_plt;
	struct Elf32_Rel* rel_dyn;
	struct Elf32_Dyn* dynamic;
	uint32_t rel_elf_start;
	uint32_t padding1;
	struct decode_struct* decode_struct;
	...
};
*/

'use strict';

const TARGET_MODULE = "libjiagu.so";
const TARGET_OFFSET = 0xdfc0;

let hooked = false;
let timer = null;

let elf_data = 0;
let decode_struct = 0;

function hook_decode_elf_seg(module) {

    if (hooked) return;

    const target = module.base.add(TARGET_OFFSET);

    console.log("[+] Module: " + module.path);
    console.log("[+] Base: " + module.base);
    console.log("[+] Target: " + target);

    Interceptor.attach(target, {

        onEnter: function (args) {

            console.log("[+] hook_decode_elf_seg called");

            // args[0] 是 struct elf_data*
            elf_data = args[0];
			decode_struct = args[1];
			
            console.log("[+] elf_data 	   = " + elf_data);
			console.log("[+] decode_struct = " + decode_struct);

            const soname       = elf_data.readPointer();       // 0x00
            console.log("========== elf_data ==========");
            console.log("soname       	   = " + soname.readCString());
			console.log("======= decode_struct ========");
			const uncompress_data = decode_struct.add(0x8).readPointer();
			console.log("uncompress_data   = " + uncompress_data);
			let v_xor = uncompress_data.readU8();
			let phdr_size = uncompress_data.add(1).readU32();
			let phdr = uncompress_data.add(5);
			let rel_plt_size = uncompress_data.add(5 + phdr_size).readU32();
			let rel_plt = uncompress_data.add(5 + phdr_size + 4);
			let rel_dyn_size = uncompress_data.add(9 + phdr_size + rel_plt_size).readU32();
			let rel_dyn = uncompress_data.add(9 + phdr_size + rel_plt_size + 4);
			let dynamic_size = uncompress_data.add(13 + phdr_size + rel_plt_size + rel_dyn_size).readU32();
			let dynamic = uncompress_data.add(13 + phdr_size + rel_plt_size + rel_dyn_size + 4);
			
			console.log("v_xor              = 0x" + v_xor.toString(16));
            console.log("phdr               = " + phdr);
            console.log("phdr_size          = 0x" + phdr_size.toString(16));
            console.log("rel_plt            = " + rel_plt);
			console.log("rel_plt_size       = 0x" + rel_plt_size.toString(16));
            console.log("rel_dyn            = " + rel_dyn);
			console.log("rel_dyn_size       = 0x" + rel_dyn_size.toString(16));
            console.log("dynamic            = " + dynamic);
			console.log("dynamic_size       = 0x" + dynamic_size.toString(16));
			
			console.log("===phdr=======================");
			
			console.log(hexdump(phdr, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));

			console.log("===relplt=====================");
			
			console.log(hexdump(rel_plt, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));

			console.log("===reldyn=====================");
			
			console.log(hexdump(rel_dyn, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));

			console.log("===dynamic====================");
			
			console.log(hexdump(dynamic, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));

            console.log("==============================");
        },

        onLeave: function (ret) {

            console.log("========== elf_data ==========");
            const soname       = elf_data.readPointer();       // 0x00
            const phdr_num     = elf_data.add(0x38).readS32();  // 0x38
            const phdr         = elf_data.add(0x3c).readPointer(); // 0x3c
            const phdr_size    = elf_data.add(0x40).readS32();  // 0x40
            const rel_plt      = elf_data.add(0x54).readPointer(); // 0x54
            const rel_dyn      = elf_data.add(0x58).readPointer(); // 0x58
            const dynamic      = elf_data.add(0x5c).readPointer(); // 0x5c
            const rel_elf_start = elf_data.add(0x60).readU32(); // 0x60

            console.log("soname             = " + soname.readCString());
            console.log("phdr_num           = " + phdr_num);
            console.log("phdr               = " + phdr);
            console.log("phdr_size          = 0x" + phdr_size.toString(16));
            console.log("rel_plt            = " + rel_plt);
            console.log("rel_dyn            = " + rel_dyn);
            console.log("dynamic            = " + dynamic);
            console.log("rel_elf_start      = 0x" + rel_elf_start.toString(16));
			console.log("===phdr=======================");
			
			console.log(hexdump(phdr, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));

			console.log("===relplt=====================");
			
			console.log(hexdump(rel_plt, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));

			console.log("===reldyn=====================");
			
			console.log(hexdump(rel_dyn, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));

			console.log("===dynamic====================");
			
			console.log(hexdump(dynamic, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));

            console.log("==============================");
        }
    });

    hooked = true;
    clearInterval(timer);

    console.log("[+] Hook installed");
}

function find_module() {

    if (hooked) return;

    const modules = Process.enumerateModules();

    for (const module of modules) {

        if (module.name === TARGET_MODULE) {
            hook_decode_elf_seg(module);
            return;
        }
    }
}

setImmediate(function () {

    console.log("[+] Script started");

    find_module();

    if (!hooked) {

        console.log("[+] Waiting for libjiagu.so");

        timer = setInterval(find_module, 1);
    }
});
